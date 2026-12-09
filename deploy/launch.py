# Avviato con `python -I`: l'unico percorso aggiunto è la cartella di root qui accanto.
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mailgw.__main__ import main

sys.exit(main())
