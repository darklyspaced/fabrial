#!/bin/bash

sudo -v

cmake --preset debug
cmake --build --preset debug-run &
PID=$!

while ! ifconfig utun19 >/dev/null 2>&1; do
    sleep 0.05
done

sudo ifconfig utun19 inet 192.168.6.6/24 192.168.6.6 up

trap 'kill $PID' INT TERM EXIT

wait $PID
