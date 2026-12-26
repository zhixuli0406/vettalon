import catalog as cards

def lookup(choice):
    result = cards.load(choice, mode='rb')
    return result
