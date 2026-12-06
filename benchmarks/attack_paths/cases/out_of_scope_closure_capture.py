import subprocess

def outer():
    command = input()

    def inner():
        subprocess.run(command, shell=False)

    return inner
