#!/bin/sh
set -eu

if [ ! -f /keys/master.key ]; then
    securestorage init /vault/data /keys/master.key
fi

exec securestorage serve /vault/data /keys/master.key \
    /usr/local/share/securestorage 8088 http://127.0.0.1:8088
