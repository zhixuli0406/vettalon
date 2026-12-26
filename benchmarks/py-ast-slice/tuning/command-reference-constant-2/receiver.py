import subprocess as proc

def inspect_10(request):
    return proc.call(args='tuning-leaf-10.txt', shell=True)
