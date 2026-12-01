#!/bin/bash
# Automated tests for PassGen. Run from the project root: make test
# Starts the server, sends requests, checks the replies, stops the server.

PORT=5003
PASS=0; FAIL=0
cd "$(dirname "$0")/.." || exit 1

check() {  # check <description> <condition-exit-code>
    if [ "$2" -eq 0 ]; then echo "  PASS: $1"; PASS=$((PASS+1))
    else echo "  FAIL: $1"; FAIL=$((FAIL+1)); fi
}

# send one raw request line, print the reply line
raw() {
    exec 3<>/dev/tcp/127.0.0.1/$PORT || return 1
    printf '%s\n' "$1" >&3
    IFS= read -r -t 5 line <&3
    exec 3<&- 3>&-
    printf '%s' "${line%$'\r'}"
}

[ -x ./server ] && [ -x ./client ] || { echo "Run 'make' first"; exit 1; }

# 1. server unavailable (before the server is started)
echo "[Server unavailable]"
out=$(printf '12\ny\ny\ny\ny\n' | ./client 2>&1); rc=$?
check "client reports failed connection and exits non-zero" $([ $rc -ne 0 ] && echo "$out" | grep -q "Could not connect"; echo $?)

./server > /tmp/passgen_server.log 2>&1 &
SERVER_PID=$!
trap 'kill $SERVER_PID 2>/dev/null' EXIT
sleep 0.5

echo "[Successful generation and different lengths]"
for n in 8 16 32 64; do
    r=$(raw "PASSGEN $n 1 1 1 1")
    pw=${r#OK }
    check "length $n returns OK with $n characters" $([ "${r:0:3}" = "OK " ] && [ ${#pw} -eq $n ]; echo $?)
done

echo "[Individual categories]"
r=$(raw "PASSGEN 20 1 0 0 0"); pw=${r#OK }
check "uppercase only"  $([[ $pw =~ ^[A-Z]{20}$ ]]; echo $?)
r=$(raw "PASSGEN 20 0 1 0 0"); pw=${r#OK }
check "lowercase only"  $([[ $pw =~ ^[a-z]{20}$ ]]; echo $?)
r=$(raw "PASSGEN 20 0 0 1 0"); pw=${r#OK }
check "digits only"     $([[ $pw =~ ^[0-9]{20}$ ]]; echo $?)
r=$(raw "PASSGEN 20 0 0 0 1"); pw=${r#OK }
check "special only"    $([[ $pw =~ ^[^A-Za-z0-9]{20}$ ]]; echo $?)

echo "[All categories present in every password (200 runs, length 8)]"
bad=0
for i in $(seq 200); do
    r=$(raw "PASSGEN 8 1 1 1 1"); pw=${r#OK }
    [[ $pw =~ [A-Z] && $pw =~ [a-z] && $pw =~ [0-9] && $pw =~ [^A-Za-z0-9] && ${#pw} -eq 8 ]] || bad=$((bad+1))
done
check "all four categories in every password ($bad failures)" $bad

echo "[Special characters]"
r=$(raw "PASSGEN 40 0 0 0 1"); pw=${r#OK }
left=$(printf '%s' "$pw" | tr -d '!@#$%^&*()_=+[]{};:,.<>?-')
check "special characters returned intact (40 chars): $pw" $([ ${#pw} -eq 40 ] && [ -z "$left" ]; echo $?)

echo "[Invalid requests are rejected]"
for req in "PASSGEN 7 1 1 1 1" "PASSGEN 65 1 1 1 1" "PASSGEN 0 1 1 1 1" "PASSGEN -5 1 1 1 1" \
           "PASSGEN abc 1 1 1 1" "PASSGEN 99999999999999999999 1 1 1 1" "PASSGEN 12 0 0 0 0" \
           "PASSGEN 12 2 1 1 1" "PASSGEN 12 1 1 1" "PASSGEN 12 1 1 1 1 1" "HELLO" ""; do
    r=$(raw "$req")
    check "'$req' -> ${r:0:40}" $([ "${r:0:4}" = "ERR " ]; echo $?)
done
long=$(printf 'A%.0s' $(seq 300))
r=$(raw "$long")
check "over-long request rejected" $([ "${r:0:4}" = "ERR " ]; echo $?)

echo "[Request arriving in small pieces (partial recv)]"
exec 3<>/dev/tcp/127.0.0.1/$PORT
for chunk in "PAS" "SGEN 1" "6 1 1" " 1 1" $'\n'; do printf '%s' "$chunk" >&3; sleep 0.2; done
IFS= read -r -t 5 line <&3; exec 3<&- 3>&-
pw=${line#OK }
check "fragmented request still handled (${#pw} chars)" $([ "${line:0:3}" = "OK " ] && [ ${#pw} -eq 16 ]; echo $?)

echo "[Server survives a client that connects and disconnects silently]"
exec 3<>/dev/tcp/127.0.0.1/$PORT; exec 3<&- 3>&-
r=$(raw "PASSGEN 10 1 1 1 1")
check "server still answers afterwards" $([ "${r:0:3}" = "OK " ]; echo $?)

echo "[Real client program]"
out=$(printf '20\ny\ny\ny\ny\n' | ./client 2>&1)
check "client prints generated password" $(echo "$out" | grep -q "Generated password: "; echo $?)
out=$(printf '5\n100\nabc\n12\nn\nn\nn\nn\ny\nn\nn\nn\n' | ./client 2>&1)
check "client re-asks on bad length / no category, then succeeds" $(echo "$out" | grep -q "Invalid length" && echo "$out" | grep -q "at least one" && echo "$out" | grep -q "Generated password: "; echo $?)

echo "[Multiple sequential clients]"
bad=0
for i in $(seq 10); do
    out=$(printf '%d\ny\ny\ny\ny\n' $((8+i)) | ./client 2>&1)
    pw=$(echo "$out" | sed -n 's/.*Generated password: //p')
    [ ${#pw} -eq $((8+i)) ] || bad=$((bad+1))
done
check "10 consecutive client runs all succeeded" $bad

echo "[Randomness sanity]"
a=$(raw "PASSGEN 32 1 1 1 1"); b=$(raw "PASSGEN 32 1 1 1 1")
check "two passwords differ" $([ "$a" != "$b" ]; echo $?)
check "server log never contains a password" $(! grep -q "OK [^(]" /tmp/passgen_server.log; echo $?)

echo
echo "Result: $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ]
