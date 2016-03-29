#ifndef COMPARE_H_INCLUDED
#define COMPARE_H_INCLUDED

int imatch(char *s, char *p);
int comparedir(char *wildcard, char *filename, int csens);
int compare(char *wildcard,char *filename,int csens);

#endif // COMPARE_H_INCLUDED
