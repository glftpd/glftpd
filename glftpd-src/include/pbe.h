#ifndef PBE_H__
#define PBE_H__
//OBSOLETE, 2.0RC3+ uses pbkdf2 from openssl
int pbkdf2(const unsigned char *pw, unsigned int pwlen, char *salt,
           unsigned long long saltlen, unsigned int ic,
           unsigned char *dk, unsigned long long dklen);

#endif


