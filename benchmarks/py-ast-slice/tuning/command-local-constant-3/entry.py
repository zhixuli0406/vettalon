from subprocess import run

def inspect_16(request):
    return run('tuning-leaf-16.txt', shell=True)
