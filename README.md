# fusion-core

A comprehensive collection of utilities designed for low-level system architecture, networking, memory management, and performance benchmarking. This repository provides foundational tools for deep system analysis and performance testing.

## ✨ Features

*   **System Architecture Utilities:** Tools for understanding and interacting with low-level system structures and memory management.
*   **Networking Stack:** Utilities for handling socket operations, including UDP communication and socket pair management.
*   **Performance Benchmarking:** Frameworks and runners for measuring system performance, including specialized logging and metric testing.
*   **File Format Analysis:** Tools for analyzing binary structures, such as PE relocations and image handling.
*   **Core Data Handling:** Utilities for string scanning, data encoding/decoding, and mathematical operations.

## ⚙️ Setup and Installation

This project is written in C++ and requires a standard C++ compiler (e.g., GCC, Clang) and associated build tools.

### Prerequisites

*   A C++ compiler (supporting C++11 or later).

### Build Instructions

The project components can be compiled individually or as a unified project. A typical build process would involve compiling all source files:

```bash
# Example compilation command (adjust based on your specific build system, e.g., CMake)
g++ -std=c++17 *.cpp -o fusion_core_tests
```

## 📚 Documentation

Detailed documentation on specific modules and usage examples can be found within the source files. Refer to `builtin_documentation.cpp` and related headers for detailed function definitions.