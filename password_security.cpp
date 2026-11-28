#include <string>
#include <argon2.h>
#include "password_security.h"

std::string hashPassword(const std::string& password,
const std::string& salt)
{
char hash[256];

int result = argon2id_hash_encoded(
    2,
    65536,
    1,
    password.c_str(),
    password.length(),
    salt.c_str(),
    salt.length(),
    32,
    hash,
    sizeof(hash)
);

if (result != ARGON2_OK)
{
    return "";
}

return std::string(hash);

}