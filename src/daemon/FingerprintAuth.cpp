/***************************************************************************
* Copyright (c) 2026 SDDM contributors
*
* This program is free software; you can redistribute it and/or modify
* it under the terms of the GNU General Public License as published by
* the Free Software Foundation; either version 2 of the License, or
* (at your option) any later version.
*
* This program is distributed in the hope that it will be useful,
* but WITHOUT ANY WARRANTY; without even the implied warranty of
* MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
* GNU General Public License for more details.
*
* You should have received a copy of the GNU General Public License
* along with this program; if not, write to the
* Free Software Foundation, Inc.,
* 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
***************************************************************************/

#include "FingerprintAuth.h"

#include "Display.h"
#include "LogindDBusTypes.h"

#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusObjectPath>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QDebug>
#include <QHash>

#include <algorithm>
#include <memory>

namespace SDDM {
    static const int MAX_FAILURES = 5;
    static const int MIN_BACKOFF = 1000;
    static const int MAX_BACKOFF = 30000;
    // An attempt that listened for this long timed out, the reader isn't broken
    static const int HEALTHY_AFTER = 10000;

    // Failed touches per user. Not in the object, because every logout
    // and display server restart creates a new Display.
    static QHash<QString, int> s_failures;

    static QDBusPendingCall callFprint(const QString &path, const QString &interface,
                                       const QString &method, const QVariantList &args = {}) {
        auto msg = QDBusMessage::createMethodCall(QStringLiteral("net.reactivated.Fprint"), path,
                                                  QStringLiteral("net.reactivated.Fprint.") + interface, method);
        msg.setArguments(args);
        return QDBusConnection::systemBus().asyncCall(msg);
    }

    FingerprintAuth::FingerprintAuth(Display *parent)
        : QObject(parent)
        , m_display(parent)
    {
        m_retryTimer.setSingleShot(true);
        connect(&m_retryTimer, &QTimer::timeout, this, &FingerprintAuth::probe);

        if (Logind::isAvailable())
            QDBusConnection::systemBus().connect(Logind::serviceName(), Logind::managerPath(), Logind::managerIfaceName(),
                                                 QStringLiteral("PrepareForSleep"), this, SLOT(prepareForSleep(bool)));
    }

    FingerprintAuth::~FingerprintAuth() {
        stopAttempt();
    }

    void FingerprintAuth::resetFailures(const QString &user) {
        s_failures.remove(user);
    }

    void FingerprintAuth::start(const QString &user, const Session &session) {
        // Every screen has its own copy of the theme, and they all ask
        const bool running = m_auth || m_probe || m_retryTimer.isActive();
        if (running && user == m_user && session.fileName() == m_session.fileName()) {
            emit stateChanged(m_state);
            return;
        }

        cancel();
        m_user = user;
        m_session = session;
        probe();
    }

    void FingerprintAuth::cancel() {
        stopAttempt();
        m_user.clear();
        m_backoff = 0;
        m_wasListening = false;
        m_state = FingerprintState::Unavailable;
    }

    Auth *FingerprintAuth::takeAuth() {
        Auth *auth = m_auth;
        m_auth = nullptr;
        auth->disconnect(this);
        auth->setParent(m_display);
        cancel();
        return auth;
    }

    void FingerprintAuth::stopAttempt() {
        m_retryTimer.stop();
        endProbe();

        if (m_auth) {
            m_auth->cancel();
            // we might have been called by one of its signals
            m_auth->deleteLater();
            m_auth = nullptr;
        }
    }

    void FingerprintAuth::endProbe() {
        if (m_probe)
            m_probe->deleteLater();
        m_probe = nullptr;
    }

    void FingerprintAuth::setState(FingerprintState state) {
        m_state = state;
        // Also emitted if it's the same: every failed touch is worth telling
        emit stateChanged(state);
    }

    void FingerprintAuth::probe() {
        stopAttempt();

        if (s_failures.value(m_user) >= MAX_FAILURES) {
            setState(FingerprintState::LockedOut);
            return;
        }

        // pam_fprintd can't tell us whether there is no reader, no finger or
        // just a timeout, so ask fprintd first. It's started on demand.
        QObject *probe = m_probe = new QObject(this);
        auto devices = new QDBusPendingCallWatcher(callFprint(QStringLiteral("/net/reactivated/Fprint/Manager"),
                                                              QStringLiteral("Manager"), QStringLiteral("GetDevices")), probe);
        connect(devices, &QDBusPendingCallWatcher::finished, this, [this, probe, devices] {
            if (probe != m_probe)
                return;

            const QDBusPendingReply<QList<QDBusObjectPath>> reply = *devices;
            if (reply.isError() || reply.value().isEmpty()) {
                // it might still be showing up if we've just booted
                qDebug() << "Fingerprint: no reader" << reply.error().message();
                retryLater(true);
                return;
            }

            const auto paths = reply.value();
            auto pending = std::make_shared<int>(paths.size());
            for (const auto &path : paths) {
                auto fingers = new QDBusPendingCallWatcher(callFprint(path.path(), QStringLiteral("Device"),
                                                                      QStringLiteral("ListEnrolledFingers"), { m_user }), probe);
                connect(fingers, &QDBusPendingCallWatcher::finished, this, [this, probe, fingers, pending] {
                    if (probe != m_probe)
                        return;

                    const QDBusPendingReply<QStringList> reply = *fingers;
                    --*pending;
                    if (!reply.isError() && !reply.value().isEmpty()) {
                        endProbe();
                        listen();
                    } else if (*pending == 0) {
                        qDebug() << "Fingerprint: no enrolled finger";
                        endProbe();
                        setState(FingerprintState::Unavailable);
                    }
                });
            }
        });
    }

    void FingerprintAuth::listen() {
        m_listening.invalidate();

        m_auth = new Auth(this);
        m_auth->setVerbose(true);
        m_auth->setFingerprint(true);
        m_reuseSessionId = m_display->setUpAuth(m_auth, m_user, m_session);

        connect(m_auth, &Auth::authentication, this, &FingerprintAuth::onAuthentication);
        connect(m_auth, &Auth::finished, this, &FingerprintAuth::onFinished);
        connect(m_auth, &Auth::info, this, [this](const QString &message) {
            qDebug() << "Fingerprint:" << message;
            // The first message is the request to touch the reader
            if (!m_listening.isValid()) {
                m_listening.start();
                m_wasListening = true;
                setState(FingerprintState::Listening);
            }
        });
        connect(m_auth, &Auth::error, this, [this](const QString &message, Auth::Error error) {
            qWarning() << "Fingerprint:" << message;
            // Unusable touch or wrong finger, onFinished() knows which one it was
            if (error == Auth::ERROR_AUTHENTICATION && m_state == FingerprintState::Listening)
                setState(FingerprintState::Retry);
        });

        m_auth->start();
    }

    void FingerprintAuth::onAuthentication(const QString &user, bool success) {
        // failures are handled when the helper exits
        if (!success)
            return;

        qDebug() << "Fingerprint: recognized" << user;
        setState(FingerprintState::Success);
        emit matched(user);
    }

    void FingerprintAuth::onFinished(Auth::HelperExitStatus status) {
        const bool healthy = m_listening.isValid() && m_listening.elapsed() >= HEALTHY_AFTER;

        m_auth->deleteLater();
        m_auth = nullptr;

        if (status == Auth::HELPER_FINGERPRINT_REFUSED) {
            // Right finger, but e.g. the password expired. Trying again won't help.
            setState(FingerprintState::LockedOut);
        } else if (status == Auth::HELPER_FINGERPRINT_NO_MATCH) {
            const int failures = ++s_failures[m_user];
            qWarning() << "Fingerprint: no match," << failures << "of" << MAX_FAILURES;
            m_backoff = 0;
            if (failures >= MAX_FAILURES) {
                setState(FingerprintState::LockedOut);
                return;
            }
            if (m_state != FingerprintState::Retry)
                setState(FingerprintState::Retry);
            m_retryTimer.start(0);
        } else if (healthy) {
            m_backoff = 0;
            m_retryTimer.start(0);
        } else {
            retryLater();
        }
    }

    void FingerprintAuth::retryLater(bool giveUpEventually) {
        endProbe();

        m_backoff = m_backoff ? std::min(m_backoff * 2, MAX_BACKOFF) : MIN_BACKOFF;
        setState(FingerprintState::Unavailable);

        // A reader that hasn't worked since the greeter started isn't worth polling
        if (giveUpEventually && !m_wasListening && m_backoff > 8 * MIN_BACKOFF)
            return;

        qDebug() << "Fingerprint: trying again in" << m_backoff << "ms";
        m_retryTimer.start(m_backoff);
    }

    void FingerprintAuth::prepareForSleep(bool sleeping) {
        if (m_user.isEmpty() || m_state == FingerprintState::LockedOut)
            return;

        stopAttempt();
        m_backoff = 0;
        setState(FingerprintState::Unavailable);

        // The reader needs a moment to come back
        if (!sleeping)
            m_retryTimer.start(MIN_BACKOFF);
    }
}
