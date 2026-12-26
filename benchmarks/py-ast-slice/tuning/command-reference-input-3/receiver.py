from subprocess import run

def inspect_22(request):
    return run(request, shell=True)
