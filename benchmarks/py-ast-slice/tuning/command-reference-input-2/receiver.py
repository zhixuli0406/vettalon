import subprocess as proc

def inspect_14(request):
    return proc.call(args=request, shell=True)
