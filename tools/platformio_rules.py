from pathlib import Path
import sys

Import("env")  # Provided by PlatformIO/SCons.

root = Path(env.subst("$PROJECT_DIR"))
sys.path.insert(0, str(root / "tools"))
from generate_rules import generate

generated = Path(env.subst("$BUILD_DIR")) / "generated"
generate(root, generated / "rules.generated.hpp")
env.Append(CPPPATH=[str(generated)])
