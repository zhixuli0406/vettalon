NOTE = 'reference.txt'

reference = open(NOTE, mode='r', opener=None)
with reference as stream:
    exists = True
