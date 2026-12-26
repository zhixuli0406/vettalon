from subprocess import run

def inspect_18(request):
    return run('tuning-leaf-18.txt', shell=True)
