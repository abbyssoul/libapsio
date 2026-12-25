"""Build probe.cpp beside this script, against the Release build of libapsio in build/Release."""
import json
import pathlib
import shlex
import subprocess

here = pathlib.Path(__file__).resolve().parent
build = here.parents[1] / 'build' / 'Release'

# The compiler, definitions and include directories of the library, without its options
compile_commands = json.loads((build / 'compile_commands.json').read_text())
command = shlex.split(compile_commands[0]['command'])
compiler = command[0]
includes = []
arguments = iter(command[1:])
for argument in arguments:
    if argument.startswith(('-DA', '-I')):  # Definitions of this project and Asio
        includes.append(argument)
    elif argument == '-isystem':
        includes += [argument, next(arguments)]

# The libraries that a test links with
links = subprocess.check_output(
    ['ninja', '-C', build, '-t', 'commands', 'test_bufferAllocation'], text=True)
link = shlex.split(links.splitlines()[-1])
libraries = link[link.index('lib/libapsio.a'):]
libraries = [str(build / name) if name.startswith('lib/') else name
             for name in libraries if name.endswith('.a') or name.startswith('-l')]

subprocess.run(
    [compiler, *includes, '-O2', '-DNDEBUG', '-std=c++23', here / 'probe.cpp',
     '-Wl,--wrap=_Znwm,--wrap=aligned_alloc', '-o', here / 'probe', *libraries],
    check=True)
