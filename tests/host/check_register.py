#!/usr/bin/env python3
"""Checks what registration does with each answer of the control server.

    python tests/host/check_register.py [-v]

Copies do_register() and its types out of components/tailtiny/src/ml_coord.c
(so it tests the code as it is) into tests/host/register_runner.c, which plays
the control server: it reads the RegisterRequest TailTiny sends and answers
with scripted HTTP/2 frames. Covers the auth key and browser login paths, an
expired node key (a new key must go out with OldNodeKey, and replace the old
one only once the server has taken it), a login that is still pending, and
that the login URL never reaches the log.

Needs gcc (or set CC) and cJSON (from CJSON_DIR or ESP-IDF; skipped if none
is found). Exits 1 and lists each problem otherwise.
"""
import os
import re
import subprocess
import sys
import tempfile

from check_coord_robustness import (CC, HERE, SRC, build_and_run, cjson_dir, extract_define,
                                    extract_function, read)

FUNCS = ['bytes_to_hex', 'has_auth_key', 'begin_key_rotation', 'plain_text_answer', 'do_register']


def main():
    cj = cjson_dir()
    if not cj:
        print('register_runner: skipped (no cJSON; set CJSON_DIR or IDF_PATH)')
        return 0
    coord = read(os.path.join(SRC, 'ml_coord.c'))
    types = re.search(r'typedef enum \{\s*REGISTER_COMPLETE,.*?\} register_ctx_t;', coord, re.S)
    if not types:
        sys.exit('register_result_t / register_ctx_t not found in ml_coord.c')
    parts = [extract_define(coord, d) for d in ('ML_REG_H2_BUF_SIZE', 'ML_REG_JSON_BUF_SIZE')]
    parts += [types.group(0)] + [extract_function(coord, f) for f in FUNCS]
    with tempfile.TemporaryDirectory() as tmp:
        with open(os.path.join(tmp, 'register_extract.c'), 'w', encoding='utf-8') as f:
            f.write('/* Copied from ml_coord.c by check_register.py */\n' + '\n\n'.join(parts) + '\n')
        obj = os.path.join(tmp, 'cJSON.o')
        subprocess.run([CC, '-O1', '-w', '-c', os.path.join(cj, 'cJSON.c'), '-o', obj], check=True)
        problems = build_and_run(tmp, 'register_runner', [os.path.join(HERE, 'register_runner.c')],
                                 [tmp, cj], ['-v'] if '-v' in sys.argv[1:] else [], [obj])
    for p in problems:
        print('FAIL: ' + p)
    print('OK' if not problems else f'{len(problems)} problem(s)')
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
