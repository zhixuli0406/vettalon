import subprocess as jobs

LABEL = 'index cards'

if __name__ == '__main__':
    jobs.check_call(('echo', LABEL), shell=False)
