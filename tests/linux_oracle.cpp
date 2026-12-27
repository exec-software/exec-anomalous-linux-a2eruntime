// Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
// SPDX-License-Identifier: MIT
// Invoke a small set of reviewed application helpers through the Linux SDK's
// original interpreter core. Never start main or rewrite the loaded program.
#include "nil_loader.hpp"

#include <fstream>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <variant>

int main(int argc, char **argv) try {
    if (argc < 4)
        throw std::runtime_error("usage: linux_oracle ROLE FILE SYMBOL [ARGS ...] ...");
    const std::string role = argv[1];
    if (role != "server" && role != "desktop")
        throw std::runtime_error("invalid role");
    std::ifstream module(argv[2], std::ios::binary);
    if (!module)
        throw std::runtime_error("cannot read the Linux NIL program");

    ny::VM vm;
    vm.setProcessExitTrapping(true);
    // Match the application launcher, including the desktop VM's default mode.
    if (role == "server")
        vm.setMemoryMode(ny::MemoryMode::SAFE_GC);
    {
        std::unordered_map<std::string, ny::Value> constants;
        const auto program = ny::parseBinaryProgram(module, constants);
        vm.loadProgram(program, constants);
    }

    // Batch cases to pay the full module validation cost only once per role.
    const std::unordered_map<std::string, int> arities = {
        {"antimatter__workspace__valid_revision", 1},
        {"antimatter__workspace__json_field", 2},
        {"antimatter__setup__default_setup", 0},
        {"nil__std__io__is_absolute", 1},
        {"nil__std__io__normalize", 1},
        {"nil__std__io__dirname", 1},
        {"nil__std__io__basename", 1},
        {"antimatter__about_host__trusted_desktop_address", 1},
        {"antimatter__desktop__main_window_title", 0},
        {"nil__std__text___pattern_validate", 1},
    };
    for (int next = 3; next < argc;) {
        const std::string name = argv[next++];
        const auto it = arities.find(name);
        if (it == arities.end() || argc - next < it->second)
            throw std::runtime_error("unknown helper or missing arguments: " + name);
        const auto previous = vm.getStack().size();
        for (int i = 0; i < it->second; ++i)
            vm.pushValue(std::string(argv[next++]));
        vm.callFunction(name, it->second);
        const auto &stack = vm.getStack();
        if (vm.getRequestedExitCode() || stack.size() != previous + 1)
            throw std::runtime_error("unexpected exit or return stack: " + name);

        // These helpers return a boolean or one line of printable UTF-8 text.
        const auto &result = stack.back();
        if (const auto *flag = std::get_if<int64_t>(&result)) {
            if (*flag != 0 && *flag != 1)
                throw std::runtime_error("invalid boolean: " + name);
            std::cout << (*flag ? "true" : "false") << '\n';
        } else if (const auto *text = std::get_if<std::string>(&result)) {
            for (unsigned char c : *text)
                if (c < 32)
                    throw std::runtime_error("unexpected control character: " + name);
            std::cout << std::quoted(*text) << '\n';
        } else {
            throw std::runtime_error("unexpected result type: " + name);
        }
    }
    return 0;
} catch (const std::exception &error) {
    std::cerr << "linux_oracle: " << error.what() << '\n';
    return 1;
}
