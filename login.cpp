#include <iostream>
#include <string>
#include <ctime>
#include <sqlite3.h>
#include <argon2.h>
#include "login.h"

using namespace std;

void loginUser(sqlite3 *db)
{
    string username, password;

    cout << "\nEnter Username: ";
    cin >> username;

    cout << "Enter Password: ";
    cin >> password;

    const char *sql =
        "SELECT password_hash, failed_attempts, locked_until "
        "FROM users WHERE username = ?;";

    sqlite3_stmt *stmt;

    sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr);

    sqlite3_bind_text(
        stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT
    );

    if (sqlite3_step(stmt) != SQLITE_ROW)
    {
        cout << "Invalid Username or Password!" << endl;
        sqlite3_finalize(stmt);
        return;
    }

    string storedHash =
        (const char*)sqlite3_column_text(stmt, 0);

    int attempts = sqlite3_column_int(stmt, 1);
    time_t lockedUntil = sqlite3_column_int64(stmt, 2);

    sqlite3_finalize(stmt);

    time_t currentTime = time(nullptr);

    if (lockedUntil > currentTime)
    {
        cout << "Account Temporarily Locked!" << endl;
        cout << "Try again after "
             << lockedUntil - currentTime
             << " seconds." << endl;
        return;
    }

    if (argon2id_verify(
        storedHash.c_str(),
        password.c_str(),
        password.length()
    ) == ARGON2_OK)
    {
        const char *update =
            "UPDATE users SET failed_attempts=0, "
            "locked_until=0 WHERE username=?;";

        sqlite3_prepare_v2(db, update, -1, &stmt, nullptr);

        sqlite3_bind_text(
            stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT
        );

        sqlite3_step(stmt);
        sqlite3_finalize(stmt);

        cout << "\nLogin Successful!" << endl;
        cout << "Welcome, " << username << "!" << endl;
    }
    else
    {
        attempts++;

        if (attempts >= 5)
        {
            const char *update =
                "UPDATE users SET failed_attempts=0, "
                "locked_until=? WHERE username=?;";

            sqlite3_prepare_v2(db, update, -1, &stmt, nullptr);

            sqlite3_bind_int64(
                stmt, 1, currentTime + 60
            );

            sqlite3_bind_text(
                stmt, 2, username.c_str(), -1, SQLITE_TRANSIENT
            );

            sqlite3_step(stmt);
            sqlite3_finalize(stmt);

            cout << "\nAccount Locked for 60 Seconds!" << endl;
        }
        else
        {
            const char *update =
                "UPDATE users SET failed_attempts=? "
                "WHERE username=?;";

            sqlite3_prepare_v2(db, update, -1, &stmt, nullptr);

            sqlite3_bind_int(stmt, 1, attempts);

            sqlite3_bind_text(
                stmt, 2, username.c_str(), -1, SQLITE_TRANSIENT
            );

            sqlite3_step(stmt);
            sqlite3_finalize(stmt);

            cout << "\nWrong Password!" << endl;
            cout << "Remaining Attempts: "
                 << 5 - attempts << endl;
        }
    }
}