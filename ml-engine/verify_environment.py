import sys
import numpy as np
import pandas as pd
import sklearn
import matplotlib
import seaborn as sns

print("=" * 45)
print("       CODELENS X - ENVIRONMENT CHECK")
print("=" * 45)

print("Python:", sys.version)
print("NumPy:", np.__version__)
print("Pandas:", pd.__version__)
print("Scikit-learn:", sklearn.__version__)
print("Matplotlib:", matplotlib.__version__)
print("Seaborn:", sns.__version__)

print("\nAll initial ML dependencies are working!")