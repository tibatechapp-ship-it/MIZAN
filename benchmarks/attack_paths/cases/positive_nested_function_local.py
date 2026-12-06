import subprocess

def handler():
    command = input()
    subprocess.run(command, shell=False)
