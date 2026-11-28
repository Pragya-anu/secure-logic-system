#include <iostream>
#include <string>
#include <sqlite3.h>
#include "registration.h"
#include "login.h"

using namespace std;

int main()
{
sqlite3 *db;

// Database Connection
int result = sqlite3_open("users.db", &db);

if (result != SQLITE_OK)
{
    cout << "Database Connection Failed!" << endl;
    return 1;
}

cout << "Database Connected Successfully!" << endl;

// Create Users Table
const char *sql = R"(
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        salt TEXT NOT NULL,
        failed_attempts INTEGER DEFAULT 0,
        is_locked INTEGER DEFAULT 0,
        locked_until INTEGER DEFAULT 0
    );
)";

char *errorMessage = nullptr;

int tableResult = sqlite3_exec(
    db, sql, nullptr, nullptr, &errorMessage
);

if (tableResult != SQLITE_OK)
{
    cout << "Table Creation Failed!" << endl;
    cout << errorMessage << endl;
    sqlite3_free(errorMessage);
    sqlite3_close(db);
    return 1;
}

// Check whether locked_until already exists
sqlite3_stmt *stmt = nullptr;

bool columnExists = false;

sqlite3_prepare_v2(
    db, "PRAGMA table_info(users);",
    -1, &stmt, nullptr
);

while (sqlite3_step(stmt) == SQLITE_ROW)
{
    const char *column =
        reinterpret_cast<const char *>(
            sqlite3_column_text(stmt, 1)
        );

    if (column && string(column) == "locked_until")
    {
        columnExists = true;
        break;
    }
}

sqlite3_finalize(stmt);

// Add missing column
if (!columnExists)
{
    const char *alterSQL =
        "ALTER TABLE users ADD COLUMN "
        "locked_until INTEGER DEFAULT 0;";

    if (sqlite3_exec(
        db, alterSQL, nullptr, nullptr, &errorMessage
    ) != SQLITE_OK)
    {
        cout << "Migration Failed!" << endl;
        cout << errorMessage << endl;
        sqlite3_free(errorMessage);
        sqlite3_close(db);
        return 1;
    }
}

cout << "Database Migration Successful!" << endl;

// Main Menu
int choice=0;

do
{
    cout << "\n================================" << endl;
    cout << "       SECURE LOGIN SYSTEM" << endl;
    cout << "================================" << endl;

    cout << "1. Register" << endl;
    cout << "2. Login" << endl;
    cout << "3. Exit" << endl;

    cout << "\nEnter your choice: ";
    cin >> choice;
if (cin.fail())
{
    cin.clear();
    cin.ignore(10000, '\n');
    cout << "Invalid input! Please enter 1, 2 or 3." << endl;
    continue;
}
    switch (choice)
    {
        case 1:
            registerUser(db);
            break;

        case 2:
            loginUser(db);
            break;

        case 3:
            cout << "Thank you!" << endl;
            break;

        default:
            cout << "Invalid Choice!" << endl;
    }

} while (choice != 3);

sqlite3_close(db);

return 0;

}