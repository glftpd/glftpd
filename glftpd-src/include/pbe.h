#ifndef PBE_H__
#define PBE_H__

int pbkdf2(const unsigned char *pw, unsigned int pwlen, char *salt,
           unsigned long long saltlen, unsigned int ic,
           unsigned char *dk, unsigned long long dklen);

#endif


