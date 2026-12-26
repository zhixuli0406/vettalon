import subprocess as tasks

def dispatch(label, enabled):
    command = label
    if enabled:
        output = tasks.check_output(args=command, shell=True)
        return output
    return None
