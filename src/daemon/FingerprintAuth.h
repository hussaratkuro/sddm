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

#ifndef SDDM_FINGERPRINTAUTH_H
#define SDDM_FINGERPRINTAUTH_H

#include <QElapsedTimer>
#include <QObject>
#include <QTimer>

#include "Auth.h"
#include "Messages.h"
#include "Session.h"

namespace SDDM {
    class Display;

    /**
     * Keeps the fingerprint reader listening for one user and session while
     * the greeter is shown. Runs next to the password authentication and
     * never touches it: Display decides which one gets the session.
     */
    class FingerprintAuth : public QObject {
        Q_OBJECT
        Q_DISABLE_COPY(FingerprintAuth)
    public:
        explicit FingerprintAuth(Display *parent);
        ~FingerprintAuth();

        void start(const QString &user, const Session &session);

        /**
         * Stops listening. The reader is released when this returns.
         */
        void cancel();

        /**
         * Hands over the helper that matched, it's going to own the session
         */
        Auth *takeAuth();

        const Session &session() const { return m_session; }
        const QString &reuseSessionId() const { return m_reuseSessionId; }

        /**
         * Forgets the failed touches of a user who has logged in
         */
        static void resetFailures(const QString &user);

    signals:
        void stateChanged(FingerprintState state);

        /**
         * A finger matched and its helper waits for permission to open the
         * session, which it gets when the slots connected to this return.
         */
        void matched(const QString &user);

    private slots:
        void prepareForSleep(bool sleeping);

    private:
        void probe();
        void listen();
        void stopAttempt();
        void endProbe();
        void retryLater(bool giveUpEventually = false);
        void setState(FingerprintState state);

        void onAuthentication(const QString &user, bool success);
        void onFinished(Auth::HelperExitStatus status);

        Display * const m_display;
        QString m_user;
        Session m_session;
        QString m_reuseSessionId;
        FingerprintState m_state { FingerprintState::Unavailable };

        Auth *m_auth { nullptr };
        // owns the pending D-Bus calls
        QObject *m_probe { nullptr };
        QTimer m_retryTimer;
        QElapsedTimer m_listening;
        int m_backoff { 0 };
        bool m_wasListening { false };
    };
}

#endif // SDDM_FINGERPRINTAUTH_H
