# इस प्रोजेक्ट को आसान तरीके से समझें

यह **मध्यम स्तर का offline packet analyzer** है। यह PCAP फ़ाइल पढ़ता है, नेटवर्क पैकेट से ज़रूरी जानकारी निकालता है, एक ही बातचीत के पैकेट जोड़ता है और rules के आधार पर हर flow के लिए `allow` या `deny` लिखता है। यह चल रहे नेटवर्क को रोकता नहीं है।

## ZIP से तुलना और हमारा दायरा

`Packet_analyzer-main.zip` में basic packet printer, अलग single-threaded DPI और अलग multi-threaded DPI जैसे कई रास्ते हैं। उसके multi-threaded हिस्से में load balancer और fast path जैसी अतिरिक्त classes भी हैं। अपने प्रोजेक्ट में **एक ही चलने वाला executable** रखा है। इससे build और interview explanation सीधे रहते हैं।

| विषय | हमारे प्रोजेक्ट में |
| --- | --- |
| Input | Ethernet/IPv4 वाली offline PCAP |
| Parsing | Ethernet, VLAN, IPv4, TCP, UDP |
| पहचान | DNS query, HTTP Host, TLS ClientHello में दिखने वाला SNI |
| Rules | IP, domain, application पर क्रम से allow/deny |
| Threads | एक reader, चुनी हुई संख्या में flow workers, एक result writer |
| Output | हर flow का JSON record और कुल summary |

ZIP के कई alternate entry points, brand-name app categories, अलग load-balancer layer और live packet dropping यहाँ नहीं जोड़े गए हैं। Resume के मुख्य दावे—C++ parsing, SNI, rules और multithreading—फिर भी चलने वाले code और tests से दिखते हैं।

## पहले single-thread चलाकर समझें

```sh
make test
./build/dpi --pcap build/fixtures/sample.pcap --rules docs/example.rules --threads 1
```

Sample में 13 packet records हैं। उनमें 9 supported TCP/UDP packets, 4 flows, 2 malformed packets, 1 fragmented packet और 1 unsupported packet है। इसलिए output की 4 JSON lines और input के 13 packet records अलग संख्याएँ हैं। JSON में `domain: null` का मतलब इस flow में hostname नहीं मिला।

## एक packet का सफ़र

```text
PCAP → libpcap reader → Ethernet/IP/TCP/UDP parser → flow table
     → DNS/HTTP/TLS पहचान → rules → JSON result
```

1. **PCAP पढ़ना:** `src/pcap_reader.cpp` फ़ाइल खोलकर एक-एक packet देता है। `caplen` बताता है कि फ़ाइल में वास्तव में कितने bytes हैं।
2. **Header पढ़ना:** `src/packet.cpp` हर header की length जाँचता है। फिर source/destination IP, port, TCP sequence और payload निकालता है। छोटा या टूटा packet गिना जाता है, उससे आगे गलत memory नहीं पढ़ी जाती।
3. **Flow बनाना:** `src/packet.cpp` दोनों endpoints को क्रम में रखकर key बनाता है। इसलिए request और reply एक ही flow में जाते हैं। `src/flow.cpp` packet count और bytes इसी flow में जोड़ता है।
4. **Application पहचानना:** `src/protocol.cpp` DNS नाम, HTTP `Host` और TLS ClientHello का SNI ढूँढ़ता है। HTTPS का content decrypt नहीं होता; केवल दिखाई देने वाला handshake metadata मिलता है।
5. **Rule लगाना:** `src/rules.cpp` rules ऊपर से नीचे पढ़ता है। पहला match verdict तय करता है। कोई match न हो तो `allow` मिलता है।
6. **Result लिखना:** `src/main.cpp` हर flow का एक JSON record लिखता है। `--threads 4` करने पर अलग flows अलग workers पर जा सकते हैं; एक flow के packets हमेशा एक ही worker के पास जाते हैं।

## Interview में 45 सेकंड में कहें

“मैंने C++20 और libpcap से offline PCAP analyzer बनाया। यह Ethernet, IPv4, TCP और UDP packets को सुरक्षित length checks के साथ parse करता है। फिर request और reply को flow में जोड़कर DNS, HTTP Host और TLS SNI से application metadata निकालता है। IP, domain और app rules से हर flow का allow/deny result देता है। अलग flows को worker threads में बाँटता है और मैंने valid, malformed तथा split-TLS captures से इसे test किया है।”

## क्या याद रखना है

- `deny` का मतलब **report में deny** है; यह firewall नहीं है।
- TLS SNI हमेशा उपलब्ध नहीं होगा। Encrypted Client Hello और अधूरे TCP data में असली domain छिप सकता है।
- चार threads हमेशा एक thread से तेज़ नहीं होंगे। हमारे [local benchmark](local-benchmark.md) में चार threads धीमे थे; इसलिए speedup का दावा नहीं करना है।
- अपनी समझ पक्की करने के लिए पहले `--threads 1` का रास्ता समझें, फिर [architecture guide](architecture.md) में queue और worker देखें।
