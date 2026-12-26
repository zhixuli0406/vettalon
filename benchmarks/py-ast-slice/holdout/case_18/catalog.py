import subprocess as procs

def preview(label='echo card'):
    current = label
    result = procs.run(args=current, shell=True)
    return result
