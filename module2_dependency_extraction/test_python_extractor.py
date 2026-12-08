
from python_extractor import extract_python_dependencies

project_path = "samples/python_project"

dependencies = extract_python_dependencies(project_path)

print("\n========== PYTHON DEPENDENCY TEST ==========\n")

for dependency in dependencies:
    print(
        dependency["name"],
        "| Version:", dependency["version"],
        "| Type:", dependency["dependency_type"],
        "| Direct:", dependency["direct"]
    )

runtime_count = sum(
    1 for d in dependencies
    if d["dependency_type"] == "runtime"
)

optional_count = sum(
    1 for d in dependencies
    if d["dependency_type"] == "optional"
)

print("\n========== SUMMARY ==========")
print("Total dependencies:", len(dependencies))
print("Runtime dependencies:", runtime_count)
print("Optional dependencies:", optional_count)

assert len(dependencies) == 8
assert runtime_count == 6
assert optional_count == 2
assert all(d["direct"] for d in dependencies)

print("\nAll Python extraction tests passed!")
