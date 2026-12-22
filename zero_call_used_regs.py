#!/usr/bin/env python3
# Copyright (c) 2026 Irrevia Studios
# SPDX-License-Identifier: BlueOak-1.0.0 OR MIT

"""Clear used call-clobbered registers during a full LTO link."""

import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
from tempfile import TemporaryDirectory

SYMBOL = r'@(?:"(?:[^"\\]|\\.)*"|[-a-zA-Z$._0-9]+)'
STRING = r'"(?:[^"\\]|\\.)*"'


def symbol_name(value):
    value = value.removeprefix('@')
    if value.startswith('"'):
        pieces = re.split(r'(\\[0-9a-fA-F]{2})', value[1:-1])
        raw = b''.join(bytes.fromhex(piece[1:]) if re.fullmatch(r'\\[0-9a-fA-F]{2}', piece)
                       else piece.encode() for piece in pieces)
        return raw.decode('utf-8', 'surrogateescape')
    return value


def definitions(text):
    groups = dict(re.findall(r'^attributes #(\d+) = \{(.*)\}$', text, re.M))
    functions = {}
    for line in text.splitlines():
        if line.startswith('define '):
            name = symbol_name(re.search(SYMBOL, line)[0])
            attributes = line + ' ' + ' '.join(groups[key] for key in
                re.findall(r'#(\d+)\b', re.sub(STRING, '""', line)))
            functions[name] = re.findall(r'"zero-call-used-regs"="([^"]*)"', attributes)
    return functions


def read_ir(llvm_dis, path):
    return subprocess.check_output([llvm_dis, path, '-o', '-'], text=True, encoding='utf-8')


def linker_options(arguments):
    """Read the output and any explicitly selected full-LTO pipeline."""
    options = iter(arguments)
    flattened = []
    output = None
    for argument in options:
        if argument == '-o':
            output = Path(next(options))
        elif argument == '-Xlinker':
            flattened.append(next(options))
        elif argument.startswith('-Wl,'):
            flattened.extend(argument.removeprefix('-Wl,').split(','))
    if output is None:
        raise SystemExit('Register clearing requires an explicit linker output')
    level = '2'
    pipeline = None
    for argument in flattened:
        if match := re.fullmatch(r'(?:--lto-|-{1,2}plugin-opt=)O([0-3])', argument):
            level = match[1]
        elif argument.startswith('--lto-newpm-passes='):
            pipeline = argument.split('=', 1)[1]
    return output, pipeline or f'lto<O{level}>'


def main():
    clang = os.environ['ZERO_CALL_REGS_CLANG']
    llvm_dis = os.environ['ZERO_CALL_REGS_LLVM_DIS']
    arguments = sys.argv[1:]
    explicit = [word for argument in arguments
                for word in (shlex.split(Path(argument[1:]).read_text())
                             if argument.startswith('@') else [argument])]
    output, pipeline = linker_options(explicit)
    with TemporaryDirectory(prefix='.zero-regs-', dir=output.parent) as directory:
        work = Path(directory).resolve()
        preview = work / 'preview.bc'
        # Run the same optimization passes when collecting and tagging symbols.
        subprocess.run([clang, *arguments, '-Xlinker', f'--lto-newpm-passes={pipeline}',
                        '-Xlinker', '--lto-emit-llvm',
                        '-Xlinker', f'--dependency-file={work / "preview.d"}',
                        '-o', preview], check=True)
        owners = definitions(read_ir(llvm_dis, preview))
        if not owners:
            raise SystemExit('The full-LTO link contained no function definitions')
        if any(any(character in name for character in ',\r\n') for name in owners):
            raise SystemExit('Unsupported function name in register-clearing CSV')
        csv = work / 'zero-registers.csv'
        csv.write_text(''.join(name + ',zero-call-used-regs=used\n' for name in owners),
                       encoding='utf-8', errors='surrogateescape')
        linked = work / output.name
        subprocess.run([clang, *arguments,
                        '-Xlinker', f'--lto-newpm-passes={pipeline},forceattrs',
                        '-Xlinker', '-mllvm', '-Xlinker', f'--forceattrs-csv-path={csv}',
                        '-Xlinker', '--save-temps=opt', '-o', linked], check=True)
        modules = sorted(work.glob(output.name + '.*.opt.bc'))
        if len(modules) != 1:
            raise SystemExit('Expected one optimized full-LTO module')
        verified = definitions(read_ir(llvm_dis, modules[0]))
        missing = sorted(name for name, settings in verified.items() if settings != ['used'])
        if missing:
            raise SystemExit('Missing zero-call-used-regs=used on: ' + ', '.join(missing[:10]))
        if verified.keys() != owners.keys():
            raise SystemExit('Register-clearing link changed the function definitions')
        os.replace(modules[0], output.with_name(modules[0].name))
        os.replace(linked, output)


if __name__ == '__main__':
    main()
