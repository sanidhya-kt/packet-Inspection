# Step 1 retrospective: PCAP foundation

The first milestone established the C++20 build, command-line program, libpcap reader, and a deterministic Python-generated capture. The final engine now reports one JSON result **per flow**, so its output differs from the temporary per-packet metadata used in that initial milestone. Continue with the [complete learning guide](learning-guide.md) for all seven steps.

## The essential idea

An offline PCAP record contains a timestamp, captured length, original wire length, and packet bytes. `pcap_open_offline()` opens the file. `pcap_next_ex()` supplies records until end of file. `pcap_datalink()` identifies what kind of link header begins those bytes. The reader accepts Ethernet (`DLT_EN10MB`) and calls the parser before requesting the next record.

The packet bytes belong to libpcap and may change on the next read. The parser must therefore inspect or copy anything a worker needs while the callback is active. It must also respect `caplen`: the original wire length may be larger than the bytes actually present in the capture.

The libpcap handle uses a `std::unique_ptr` with a custom closer. This is **RAII**: releasing a resource is tied to object lifetime, so `pcap_close()` runs even if an exception interrupts processing.

## Run and observe

```sh
make fixture
make test
./build/dpi --pcap build/fixtures/sample.pcap
```

Compare the summary's `packets` and `flows` fields. Two packets with the same canonical endpoints and transport belong to one flow, while different conversations produce separate JSON records.

**Exercise:** open `tests/generate_fixture.py` and identify the global PCAP header and the per-packet record header written with `struct.pack`. Explain why the generator sets captured and wire lengths equal for its complete synthetic packets.
