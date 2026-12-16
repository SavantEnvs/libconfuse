/*
 * libFuzzer harness: libconfuse's string-driven setter API.
 *
 * Applications set values from strings they did not parse with the lexer
 * (command lines, other config stores, IPC).  This harness drives that API:
 * the input is split on '\n' into records; each record's first byte picks an
 * operation and an option, the rest of the record is the string argument
 * (raw bytes, never filtered by the lexer).  Operations: cfg_setopt(),
 * cfg_setmulti() over the following records, cfg_addtsec()/cfg_rmtsec(),
 * cfg_opt_setcomment(), cfg_parse_boolean().  The result is printed with
 * cfg_print(), which quotes/escapes whatever was stored.  A fresh cfg_t is
 * built per input, so no state carries between inputs.
 */
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "confuse.h"

#define MAX_RECORDS 64

static FILE *devnull;

static void quiet_error(cfg_t *cfg, const char *fmt, va_list ap)
{
	(void)cfg;
	(void)fmt;
	(void)ap;
}

static cfg_opt_t sec_opts[] = {
	CFG_STR("host", "localhost", CFGF_NONE),
	CFG_INT("port", 21, CFGF_NONE),
	CFG_OCTETS("key", NULL, CFGF_NONE),
	CFG_END()
};

static cfg_opt_t opts[] = {
	CFG_STR("str", "default", CFGF_NONE),
	CFG_INT("int", 42, CFGF_NONE),
	CFG_INT64("i64", 0, CFGF_NONE),
	CFG_UINT32("u32", 0, CFGF_NONE),
	CFG_UINT64("u64", 0, CFGF_NONE),
	CFG_INT8("i8", 0, CFGF_NONE),
	CFG_INT16("i16", 0, CFGF_NONE),
	CFG_INT32("i32", 0, CFGF_NONE),
	CFG_UINT8("u8", 0, CFGF_NONE),
	CFG_UINT16("u16", 0, CFGF_NONE),
	CFG_FLOAT("float", 0.5, CFGF_NONE),
	CFG_BOOL("bool", cfg_true, CFGF_NONE),
	CFG_OCTETS("octets", "01:02", CFGF_NONE),
	CFG_STR_LIST("strs", "{x, y}", CFGF_NONE),
	CFG_INT_LIST("ints", "{1, 2, 3}", CFGF_NONE),
	CFG_UINT64_LIST("u64s", NULL, CFGF_NONE),
	CFG_FLOAT_LIST("floats", "{0.25}", CFGF_NONE),
	CFG_BOOL_LIST("bools", "{true, off}", CFGF_NONE),
	CFG_OCTETS_LIST("octs", "{00:01, \"ab\"}", CFGF_NONE),
	CFG_SEC("server", sec_opts, CFGF_MULTI | CFGF_TITLE),
	CFG_END()
};

/* the non-section options above, the ones cfg_setopt() takes a value string for */
#define NVALUE_OPTS 19

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;
	devnull = fopen("/dev/null", "w");
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char *buf, *rec[MAX_RECORDS];
	unsigned int nrec = 0, i;
	cfg_t *cfg;
	char *p, *end;

	buf = malloc(size + 1);
	if (!buf)
		return 0;
	memcpy(buf, data, size);
	buf[size] = '\0';

	/* records are the '\n'-separated parts; a NUL inside one ends that string */
	p = buf;
	end = buf + size;
	while (p <= end && nrec < MAX_RECORDS) {
		char *nl = memchr(p, '\n', (size_t)(end - p));

		rec[nrec++] = p;
		if (!nl)
			break;
		*nl = '\0';
		p = nl + 1;
	}

	cfg = cfg_init(opts, CFGF_COMMENTS);
	if (!cfg) {
		free(buf);
		return 0;
	}
	cfg_set_error_function(cfg, quiet_error);

	for (i = 0; i < nrec; i++) {
		unsigned char sel = (unsigned char)rec[i][0];
		char *arg = sel ? rec[i] + 1 : rec[i];
		cfg_opt_t *opt = cfg_getnopt(cfg, (sel >> 3) % NVALUE_OPTS);

		switch (sel & 7) {
		case 0:
		case 1:
			(void)cfg_setopt(cfg, opt, arg);
			break;
		case 2: {
			/* the next n records are the values */
			unsigned int n = nrec - i - 1;

			if (n > 8)
				n = 8;
			if (n)
				(void)cfg_opt_setmulti(cfg, opt, n, &rec[i + 1]);
			i += n;
			break;
		}
		case 3:
			(void)cfg_addtsec(cfg, "server", arg);
			break;
		case 4:
			(void)cfg_rmtsec(cfg, "server", arg);
			break;
		case 5:
			(void)cfg_opt_setcomment(opt, arg);
			break;
		case 6:
			(void)cfg_parse_boolean(arg);
			break;
		case 7: {
			cfg_t *sec = cfg_size(cfg, "server") ? cfg_getnsec(cfg, "server", 0) : NULL;

			if (sec)
				(void)cfg_setopt(sec, cfg_getnopt(sec, (sel >> 3) % 3), arg);
			break;
		}
		}
	}

	if (devnull)
		cfg_print(cfg, devnull);
	cfg_free(cfg);
	free(buf);
	return 0;
}
