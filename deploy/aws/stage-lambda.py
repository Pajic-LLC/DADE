#!/usr/bin/env python3
"""Stage only runtime source for SAM; no tests, credentials, or Git metadata."""
from pathlib import Path
import shutil
here=Path(__file__).resolve().parent
source=here.parent.parent/"reference"/"python"
dest=here/".build"/"issuer"
if dest.exists():shutil.rmtree(dest)
dest.mkdir(parents=True)
for file in source.glob("dade_*.py"):shutil.copy2(file,dest/file.name)
shutil.copy2(source/"requirements.txt",dest/"requirements.txt")
print("Staged Lambda runtime in",dest)
