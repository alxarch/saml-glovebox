#!/bin/sh
# Checks that the executable has no code that opens a socket, resolves a name or starts
# a process: the C library functions for that work must not be in it.
#
#   tools/check-symbols.sh EXECUTABLE COMPILER
#
# EXECUTABLE is the executable before strip. The link removes each function that no code
# uses (--gc-sections), so a function that is in the executable has a user. Fil-C gives
# the name pizlonated_NAME to the compiled function NAME.
#
# The Fil-C runtime is not checked: it has a native entry for each system call, also
# for socket, with or without a user. The check is for the code that Fil-C compiles: the
# C library, the libraries and the code of this project.
#
# The script first links a small program that calls socket and fork with COMPILER, and
# looks for the two names in it. If it does not find them, the names of Fil-C changed and
# the check would pass for each executable: that is a failure.
#
# `make check-symbols` and the build stage of the Dockerfile run the script.
set -eu

if [ "$#" -ne 2 ]; then
    echo "usage: $0 EXECUTABLE COMPILER" >&2
    exit 2
fi
executable=$1
compiler=$2

# The network: sockets and name resolution.
network="socket socketpair connect bind listen accept accept4 shutdown
send sendto sendmsg sendmmsg recv recvfrom recvmsg recvmmsg
getsockopt setsockopt getsockname getpeername
getaddrinfo getnameinfo gethostbyname gethostbyname2 gethostbyname_r gethostbyaddr
gethostbyaddr_r res_init res_query res_search res_send getifaddrs if_nameindex"
# A second process or new code in this one.
process="fork vfork execve execv execvp execvpe execl execlp execle fexecve
posix_spawn posix_spawnp system popen dlopen"

# The names of the functions of an executable, one on each line.
names_of() {
    nm "$1" | awk '{ print $NF }'
}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cat > "$work/control.cpp" <<'SOURCE'
#include <sys/socket.h>
#include <unistd.h>
int main() { return socket(AF_INET, SOCK_STREAM, 0) + fork(); }
SOURCE
"$compiler" -static -Wl,--gc-sections -o "$work/control" "$work/control.cpp"
names_of "$work/control" > "$work/control.names"
for name in socket fork; do
    if ! grep --quiet --line-regexp "pizlonated_$name" "$work/control.names"; then
        echo "check-symbols: the control program has no pizlonated_$name: the check" \
            "does not know the names of this compiler" >&2
        exit 1
    fi
done

names_of "$executable" > "$work/names"
if ! grep --quiet --line-regexp "pizlonated_main" "$work/names"; then
    echo "check-symbols: $executable has no symbols: give the executable before strip" >&2
    exit 1
fi

failed=0
for name in $network $process; do
    if grep --quiet --line-regexp "pizlonated_$name" "$work/names"; then
        echo "check-symbols: $executable has the function $name" >&2
        failed=1
    fi
done
if [ "$failed" -ne 0 ]; then
    exit 1
fi
echo "check-symbols: OK"
