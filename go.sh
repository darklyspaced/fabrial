#!/bin/bash

sudo -v

cmake -S . -B build
cmake --build build --target run &
PID=$!

while ! ifconfig utun20 >/dev/null 2>&1; do
    sleep 0.05
done

sudo ifconfig utun20 inet 192.168.6.6/24 192.168.6.6 up

trap 'kill $PID' INT TERM EXIT

wait $PID
