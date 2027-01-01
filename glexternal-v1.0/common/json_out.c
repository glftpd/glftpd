#include <json_out.h>
#include <string.h>

static size_t valid_utf8_len(const unsigned char *p, size_t rem)
{
    unsigned char c = p[0];

    if (c < 0x80)
        return 1;
    if (c >= 0xC2 && c <= 0xDF) {
        if (rem >= 2 && (p[1] & 0xC0) == 0x80)
            return 2;
        return 0;
    }
    if (c == 0xE0) {
        if (rem >= 3 && p[1] >= 0xA0 && p[1] <= 0xBF && (p[2] & 0xC0) == 0x80)
            return 3;
        return 0;
    }
    if ((c >= 0xE1 && c <= 0xEC) || (c >= 0xEE && c <= 0xEF)) {
        if (rem >= 3 && (p[1] & 0xC0) == 0x80 && (p[2] & 0xC0) == 0x80)
            return 3;
        return 0;
    }
    if (c == 0xED) {
        if (rem >= 3 && p[1] >= 0x80 && p[1] <= 0x9F && (p[2] & 0xC0) == 0x80)
            return 3;
        return 0;
    }
    if (c == 0xF0) {
        if (rem >= 4 && p[1] >= 0x90 && p[1] <= 0xBF &&
            (p[2] & 0xC0) == 0x80 && (p[3] & 0xC0) == 0x80)
            return 4;
        return 0;
    }
    if (c >= 0xF1 && c <= 0xF3) {
        if (rem >= 4 && (p[1] & 0xC0) == 0x80 &&
            (p[2] & 0xC0) == 0x80 && (p[3] & 0xC0) == 0x80)
            return 4;
        return 0;
    }
    if (c == 0xF4) {
        if (rem >= 4 && p[1] >= 0x80 && p[1] <= 0x8F &&
            (p[2] & 0xC0) == 0x80 && (p[3] & 0xC0) == 0x80)
            return 4;
        return 0;
    }
    return 0;
}

void json_print_string_n(FILE *out, const char *s, size_t maxlen)
{
    const unsigned char *p;
    size_t len = 0;
    size_t i = 0;

    if (s == NULL) {
        fputs("null", out);
        return;
    }

    while (len < maxlen && s[len] != '\0')
        len++;

    p = (const unsigned char *) s;
    fputc('"', out);
    while (i < len) {
        unsigned char c = p[i];
        switch (c) {
        case '"':
            fputs("\\\"", out);
            i++;
            break;
        case '\\':
            fputs("\\\\", out);
            i++;
            break;
        case '\b':
            fputs("\\b", out);
            i++;
            break;
        case '\f':
            fputs("\\f", out);
            i++;
            break;
        case '\n':
            fputs("\\n", out);
            i++;
            break;
        case '\r':
            fputs("\\r", out);
            i++;
            break;
        case '\t':
            fputs("\\t", out);
            i++;
            break;
        default:
            if (c < 0x20) {
                fprintf(out, "\\u%04x", (unsigned int) c);
                i++;
            } else if (c < 0x80) {
                fputc((int) c, out);
                i++;
            } else {
                size_t ulen = valid_utf8_len(p + i, len - i);
                if (ulen > 0) {
                    fwrite(p + i, 1, ulen, out);
                    i += ulen;
                } else {
                    fprintf(out, "\\u%04x", (unsigned int) c);
                    i++;
                }
            }
            break;
        }
    }
    fputc('"', out);
}

void json_print_string(FILE *out, const char *s)
{
    if (s == NULL) {
        fputs("null", out);
        return;
    }
    json_print_string_n(out, s, strlen(s));
}

void json_print_double(FILE *out, double val, int precision)
{
    if (val - val != 0.0)
        val = 0.0;
    if (val == 0.0)
        val = 0.0;
    if (precision < 0)
        precision = 0;
    fprintf(out, "%.*f", precision, val);
}
