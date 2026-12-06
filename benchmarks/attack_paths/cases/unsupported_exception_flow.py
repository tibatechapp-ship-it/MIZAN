import subprocess

command = input()
try:
    subprocess.run(command, shell=False)
except OSError:
    print("failed")
