#ifndef UNITS_H_INCLUDED
#define UNITS_H_INCLUDED

// units.c

extern const char *speedunits[];
extern const char *sizeunits[];
extern unsigned int speedindex;
extern unsigned int sizeindex;

void getunits();

float calc_display_val(unsigned long long kbytes, unsigned int index);

#endif // UNITS_H_INCLUDED
