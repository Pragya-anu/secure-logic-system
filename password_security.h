#ifndef PASSWORD_SECURITY_H
#define PASSWORD_SECURITY_H

#include <string>

std::string hashPassword(const std::string& password,
const std::string& salt);

#endif