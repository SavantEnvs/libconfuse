/*
 * libFuzzer harness: libconfuse configuration text through cfg_parse_buf().
 *
 * The fuzz input is the configuration text.  cfg_parse_buf() takes a
 * NUL-terminated string (confuse.h), so the input is copied and terminated.
 * The schema covers every value type, list syntax ({ } and JSON [ ]), plain,
 * MULTI/TITLE, raw and key=value sections, comments and unknown-option
 * skipping (CFGF_IGNORE_UNKNOWN, the path guarded by upstream 775fca5).  On a
 * successful parse the tree is printed (cfg_print) and walked with getters.
 * No include() function is registered, so the input cannot open files.
 */
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "confuse.h"

static FILE *devnull;

static void quiet_error(cfg_t *cfg, const char *fmt, va_list ap)
{
	(void)cfg;
	(void)fmt;
	(void)ap;
}

static int func_cb(cfg_t *cfg, cfg_opt_t *opt, int argc, const char **argv)
{
	int i;
	size_t total = 0;

	(void)cfg;
	(void)opt;
	for (i = 0; i < argc; i++)
		total += strlen(argv[i]);
	return total > 4096 ? -1 : 0;
}

static int ask_cb(cfg_t *cfg, cfg_opt_t *opt, const char *value, void *result)
{
	if (strcmp(value, "yes") == 0)
		*(long int *)result = 1;
	else if (strcmp(value, "no") == 0)
		*(long int *)result = 2;
	else if (strcmp(value, "maybe") == 0)
		*(long int *)result = 3;
	else {
		cfg_error(cfg, "Invalid value for option %s: %s", opt->name, value);
		return -1;
	}
	return 0;
}

static int validate_server(cfg_t *cfg, cfg_opt_t *opt)
{
	cfg_t *sec = cfg_opt_getnsec(opt, cfg_opt_size(opt) - 1);

	if (!sec)
		return -1;
	if (cfg_getint(sec, "port") < 0) {
		cfg_error(cfg, "negative port");
		return -1;
	}
	return 0;
}

static cfg_opt_t inner_opts[] = {
	CFG_INT("depth", 0, CFGF_NONE),
	CFG_STR_LIST("tags", "{a, b}", CFGF_NONE),
	CFG_BOOL("on", cfg_false, CFGF_NONE),
	CFG_END()
};

static cfg_opt_t server_opts[] = {
	CFG_STR("host", "localhost", CFGF_NONE),
	CFG_INT("port", 21, CFGF_NONE),
	CFG_FLOAT("weight", 1.5, CFGF_NONE),
	CFG_OCTETS("key", NULL, CFGF_NONE),
	CFG_INT_LIST("ports", "{1, 2}", CFGF_NONE),
	CFG_SEC("inner", inner_opts, CFGF_MULTI | CFGF_TITLE | CFGF_NO_TITLE_DUPES),
	CFG_FUNC("func", func_cb),
	CFG_END()
};

static cfg_opt_t opts[] = {
	CFG_STR("name", "default", CFGF_NONE),
	CFG_STR("single", NULL, CFGF_NO_MULTILINE),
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
	CFG_INT64_LIST("i64s", NULL, CFGF_NONE),
	CFG_UINT8_LIST("u8s", NULL, CFGF_NONE),
	CFG_FLOAT_LIST("floats", "{3.567e2, 0.2, -47.11}", CFGF_NONE),
	CFG_BOOL_LIST("bools", "{true, off}", CFGF_NONE),
	CFG_OCTETS_LIST("octs", NULL, CFGF_NONE),
	CFG_INT_CB("ask", 3, CFGF_NONE, ask_cb),
	CFG_INT_LIST_CB("asks", "{maybe, yes, no}", CFGF_NONE, ask_cb),
	CFG_STR("old", NULL, CFGF_DEPRECATED | CFGF_DROP),
	CFG_INT("nodef", 0, CFGF_NODEFAULT),
	CFG_SEC("server", server_opts, CFGF_MULTI | CFGF_TITLE),
	CFG_SEC("single_sec", inner_opts, CFGF_TITLE),
	CFG_SEC("plain", inner_opts, CFGF_NONE),
	CFG_SEC("env", NULL, CFGF_KEYSTRVAL),
	CFG_RAWSEC("raw", CFGF_NONE),
	CFG_RAWSEC("rawblk", CFGF_TITLE | CFGF_MULTI),
	CFG_FUNC("func", func_cb),
	CFG_END()
};

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;
	devnull = fopen("/dev/null", "w");
	return 0;
}

static void walk(cfg_t *cfg)
{
	unsigned int i, j;

	for (i = 0; i < cfg_num(cfg); i++) {
		cfg_opt_t *opt = cfg_getnopt(cfg, i);
		unsigned int n;

		if (!opt)
			continue;
		n = cfg_opt_size(opt);
		(void)cfg_opt_getcomment(opt);
		for (j = 0; j < n; j++) {
			size_t len;

			switch (opt->type) {
			case CFGT_SEC:
				walk(cfg_opt_getnsec(opt, j));
				break;
			case CFGT_STR:
				(void)cfg_opt_getnstr(opt, j);
				break;
			case CFGT_OCTETS:
				(void)cfg_opt_getnoctets(opt, j, &len);
				break;
			case CFGT_FLOAT:
				(void)cfg_opt_getnfloat(opt, j);
				break;
			case CFGT_BOOL:
				(void)cfg_opt_getnbool(opt, j);
				break;
			default:
				break;
			}
		}
	}
	(void)cfg_title(cfg);
	(void)cfg_getraw(cfg);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char *buf;
	cfg_t *cfg;

	buf = malloc(size + 1);
	if (!buf)
		return 0;
	memcpy(buf, data, size);
	buf[size] = '\0';

	cfg = cfg_init(opts, CFGF_IGNORE_UNKNOWN | CFGF_COMMENTS | CFGF_JSON_LISTS);
	if (cfg) {
		cfg_set_error_function(cfg, quiet_error);
		cfg_set_validate_func(cfg, "server", validate_server);
		if (cfg_parse_buf(cfg, buf) == CFG_SUCCESS) {
			walk(cfg);
			if (devnull)
				cfg_print(cfg, devnull);
		}
		cfg_free(cfg);
	}
	free(buf);
	return 0;
}
