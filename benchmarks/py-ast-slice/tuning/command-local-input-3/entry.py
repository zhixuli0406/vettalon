from subprocess import run

def inspect_20(request):
    return run(request, shell=True)
