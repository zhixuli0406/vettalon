import subprocess as proc

def inspect_12(request):
    return proc.call(args=request, shell=True)
