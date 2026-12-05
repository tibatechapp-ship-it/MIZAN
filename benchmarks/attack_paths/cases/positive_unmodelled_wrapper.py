import shlex
import subprocess

command = input()
wrapped = shlex.quote(command)
subprocess.run(wrapped, shell=True)
