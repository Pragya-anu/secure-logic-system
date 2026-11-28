#include <iostream>
#include <string>
#include <sqlite3.h>
#include <random>
#include "registration.h"
#include "password_security.h"

std::string generateSalt()
{
try
{
std::random_device rd;

    unsigned char salt[16];

    for (int i = 0; i < 16; i++)
    {
        salt[i] = static_cast<unsigned char>(rd() & 0xFF);
    }

    static const char hex[] = "0123456789abcdef";

    std::string result;

    for (int i = 0; i < 16; i++)
    {
        result += hex[salt[i] >> 4];
        result += hex[salt[i] & 0x0F];
    }

    return result;
}
catch (...)
{
    return "";
}

}

void registerUser(sqlite3 *db)
{
if (db == nullptr)
{
std::cout << "Database Error!" << std::endl;
return;
}

std::string username, password;

std::cout << "\nEnter Username: ";
if (!(std::cin >> username))
{
    std::cout << "Invalid Username Input!" << std::endl;
    return;
}

std::cout << "Enter Password: ";
if (!(std::cin >> password))
{
    std::cout << "Invalid Password Input!" << std::endl;
    return;
}

if (username.empty() || password.empty())
{
    std::cout << "Username and Password Required!" << std::endl;
    return;
}

std::string salt = generateSalt();

if (salt.empty())
{
    std::cout << "Salt Generation Failed!" << std::endl;
    return;
}

std::string hashedPassword = hashPassword(password, salt);

if (hashedPassword.empty())
{
    std::cout << "Password Hashing Failed!" << std::endl;
    return;
}

const char *sql =
    "INSERT INTO users (username, password_hash, salt) "
    "VALUES (?, ?, ?);";

sqlite3_stmt *stmt = nullptr;

int result = sqlite3_prepare_v2(
    db, sql, -1, &stmt, nullptr
);

if (result != SQLITE_OK)
{
    std::cout << "Database Preparation Failed!" << std::endl;
    return;
}

bool bindingSuccessful =
    sqlite3_bind_text(
        stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT
    ) == SQLITE_OK &&

    sqlite3_bind_text(
        stmt, 2, hashedPassword.c_str(), -1, SQLITE_TRANSIENT
    ) == SQLITE_OK &&

    sqlite3_bind_text(
        stmt, 3, salt.c_str(), -1, SQLITE_TRANSIENT
    ) == SQLITE_OK;

if (!bindingSuccessful)
{
    std::cout << "Database Binding Failed!" << std::endl;
    sqlite3_finalize(stmt);
    return;
}

result = sqlite3_step(stmt);

if (result == SQLITE_DONE)
{
    std::cout << "\nRegistration Successful!" << std::endl;
}
else if (result == SQLITE_CONSTRAINT)
{
    std::cout << "\nUsername Already Exists!" << std::endl;
}
else
{
    std::cout << "\nRegistration Failed!" << std::endl;
}

sqlite3_finalize(stmt);

}