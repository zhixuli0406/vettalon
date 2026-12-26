import subprocess as proc

def inspect_8(request):
    return proc.call(args='tuning-leaf-8.txt', shell=True)
