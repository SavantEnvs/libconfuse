#!/usr/bin/env bash
#
# mayhem/build.sh — build libconfuse's fuzz targets and its test suite.
#
# Runs in the commit image as `mayhem` in /mayhem; idempotent and offline (autotools + flex come
# from the base image, nothing is fetched).
#   1) a sanitized + SanCov-instrumented static libconfuse (out of tree, mayhem/build-fuzz/), whose
#      examples/env and mayhem/harnesses/cfgtest.c are the two file-input targets;
#   2) the two libFuzzer harnesses in mayhem/harnesses/, each also linked against the standalone driver;
#   3) the upstream test suite (tests/) plus the examples with NORMAL flags, out of tree in
#      mayhem/build-test/, for mayhem/test.sh to run.
# All outputs live under mayhem/{build-fuzz,build-test,out}/, which mayhem/.gitignore ignores.
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

SRC="${SRC:-/mayhem}"
cd "$SRC"
M="$SRC/mayhem"
OUT="$M/out"
mkdir -p "$OUT" "$M/build-fuzz" "$M/build-test"

# Generate configure (autoreconf; re-running is harmless).
[ -x configure ] || ./autogen.sh

CONF=(--disable-shared --enable-static --disable-nls)

# LeakSanitizer off at build time (SPEC §6.2 item 15); ASan + UBSan stay halting.
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$M/lsan_off.cc" -o "$OUT/lsan_off.o"

# 1) Sanitized, SanCov-instrumented library + examples (the hook is linked into both examples).
FUZZ_CFLAGS="$SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS"
(
	cd "$M/build-fuzz"
	if [ ! -f Makefile ] || [ "$(cat .mayhem-cflags 2>/dev/null)" != "$FUZZ_CFLAGS" ]; then
		"$SRC/configure" "${CONF[@]}" CC="$CC" CFLAGS="$FUZZ_CFLAGS" LDFLAGS="$SANITIZER_FLAGS -fsanitize=fuzzer-no-link"
		printf '%s' "$FUZZ_CFLAGS" > .mayhem-cflags
	fi
	make -j"$MAYHEM_JOBS" -C src
	rm -f examples/env
	make -j"$MAYHEM_JOBS" -C examples env LIBS="$OUT/lsan_off.o"
)
LIB="$M/build-fuzz/src/.libs/libconfuse.a"
[ -f "$LIB" ]
cp -f "$M/build-fuzz/examples/env" "$OUT/env"
# cfgtest: our copy of examples/cfgtest.c that prints to /dev/null instead of writing test.conf.out
# into the cwd (see the header of mayhem/harnesses/cfgtest.c).
$CC $FUZZ_CFLAGS -I"$SRC/src" -I"$M/build-fuzz" "$M/harnesses/cfgtest.c" "$OUT/lsan_off.o" "$LIB" \
	$SANITIZER_FLAGS -fsanitize=fuzzer-no-link -o "$OUT/cfgtest"

$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"

# 2) libFuzzer harnesses + standalone reproducers.
for h in fuzz_parse_buf fuzz_setopt; do
	$CC $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE -I"$SRC/src" \
		"$M/harnesses/$h.c" "$OUT/lsan_off.o" "$LIB" -o "$OUT/$h"
	$CC $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link -I"$SRC/src" \
		"$M/harnesses/$h.c" "$OUT/standalone_main.o" "$OUT/lsan_off.o" "$LIB" -o "$OUT/$h-standalone"
done

# 3) Test suite + examples with the project's normal flags (the oracle build).
(
	cd "$M/build-test"
	if [ ! -f Makefile ]; then
		env -u CFLAGS -u LDFLAGS "$SRC/configure" "${CONF[@]}" CC="$CC" CFLAGS="-O2 $COVERAGE_FLAGS" LDFLAGS="$COVERAGE_FLAGS"
	fi
	make -j"$MAYHEM_JOBS" -C src
	make -j"$MAYHEM_JOBS" -C examples env cfgtest
	make -j"$MAYHEM_JOBS" -C tests check TESTS=
)
echo "build.sh: done"
ls -l "$OUT"
