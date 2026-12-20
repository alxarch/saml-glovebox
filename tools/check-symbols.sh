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
# The Fil-C runtime has an entry for each system call, pizlonated_zsys_NAME, also for
# socket, with or without a user. Code can call an entry with no C library function, so
# the script also reads the machine code: no function outside the runtime reaches an
# entry for a socket or a process, directly or through other functions. Code that Fil-C compiles has no other way to the kernel: Fil-C refuses a
# system call instruction in inline assembly, and its syscall function calls the entry
# of a number from its own list, so this check sees those calls too.
#
# Not checked: a call through a pointer to an entry, and the code of the Fil-C runtime.
#
# The script first links a small program that calls socket and fork with COMPILER, and
# looks for the names and the calls in it. If it does not find them, the names of Fil-C
# changed and the check would pass for each executable: that is a failure.
#
# OBJDUMP names the objdump for the executable (default: objdump).
# LINKER names the linker of the small program, the one of the executable (default: the linker
# of COMPILER).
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

# The entries of the runtime for the same work.
entries="socket socketpair connect bind listen accept accept4 shutdown
sendto sendmsg sendmmsg recvfrom recvmsg recvmmsg
getsockopt setsockopt getsockname getpeername
fork fork_impl execve fexecve dlopen"

# The names of the functions of an executable, one on each line.
names_of() {
    nm "$1" | awk '{ print $NF }'
}

# The functions of an executable that reach an entry of `entries`, one on each line,
# with no function of the runtime. Fil-C gives a compiled function NAME the names
# pizlonated_NAME and pizlonatedF<letters><number>_NAME; the script uses NAME for both.
# On arm64 mold can put a NAME$thunk<number> between a far call and NAME: it is NAME here.
# It reads each instruction that names a function, and goes from each entry to the
# functions that name it, and to the functions that name those. A function zsys_NAME is
# an entry of the runtime or the function of a header that calls one: the runtime has
# entries that call other entries, for example zsys_fork calls zsys_fork_impl. So only a
# function with a different name shows that code outside the runtime uses an entry.
reaching_functions_of() {
    "${OBJDUMP:-objdump}" --disassemble --no-show-raw-insn "$1" | awk -v entries="$entries" '
        function plain(symbol) {
            gsub(/^<|>:?$/, "", symbol)
            sub(/\$thunk[0-9]+$/, "", symbol)
            if (symbol !~ /^pizlonated/ || symbol ~ /\+0x/) {
                return ""
            }
            if (sub(/^pizlonatedF[A-Z]+[0-9]+_/, "", symbol) == 0) {
                sub(/^pizlonated_/, "", symbol)
            }
            return symbol
        }
        /^[0-9a-f]+ <.*>:$/ { current = plain($2); next }
        />$/ {
            target = plain($NF)
            if (current != "" && target != "" && target != current &&
                !((target, current) in edge)) {
                edge[target, current] = 1
                users[target] = users[target] " " current
            }
        }
        END {
            count = split(entries, list, /[ \n]+/)
            last = 0
            for (i = 1; i <= count; i++) {
                if (list[i] != "") {
                    name = "zsys_" list[i]
                    reached[name] = 1
                    queue[++last] = name
                }
            }
            for (i = 1; i <= last; i++) {
                found = split(users[queue[i]], user, " ")
                for (j = 1; j <= found; j++) {
                    if (!(user[j] in reached)) {
                        reached[user[j]] = 1
                        queue[++last] = user[j]
                    }
                }
            }
            for (name in reached) {
                if (name !~ /^zsys_/) {
                    print name
                }
            }
        }' | sort
}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cat > "$work/control.cpp" <<'SOURCE'
#include <sys/socket.h>
#include <unistd.h>
int main() { return socket(AF_INET, SOCK_STREAM, 0) + fork(); }
SOURCE
"$compiler" -static ${LINKER:+"--ld-path=$LINKER"} -Wl,--gc-sections \
    -o "$work/control" "$work/control.cpp"
names_of "$work/control" > "$work/control.names"
for name in socket fork; do
    if ! grep --quiet --line-regexp "pizlonated_$name" "$work/control.names"; then
        echo "check-symbols: the control program has no pizlonated_$name: the check" \
            "does not know the names of this compiler" >&2
        exit 1
    fi
done
reaching_functions_of "$work/control" > "$work/control.reaching"
for name in socket fork main; do
    if ! grep --quiet --line-regexp "$name" "$work/control.reaching"; then
        echo "check-symbols: the control program does not show that $name reaches an" \
            "entry of the runtime: the check cannot read the calls of this compiler" >&2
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
reaching_functions_of "$executable" > "$work/reaching"
if [ -s "$work/reaching" ]; then
    echo "check-symbols: these functions of $executable reach a runtime entry for a" \
        "socket or a process:" >&2
    head -n 20 "$work/reaching" >&2
    failed=1
fi
if [ "$failed" -ne 0 ]; then
    exit 1
fi
echo "check-symbols: OK"
