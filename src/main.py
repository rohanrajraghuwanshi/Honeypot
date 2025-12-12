# src/main.py
from .honeypot import Honeypot

def main():
    hp = Honeypot()
    hp.start()

if __name__ == "__main__":
    main()
