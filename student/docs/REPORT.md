# Network Security Lab Report

Name:
Vicente Pérez Garbín

## People consulted

None

## References

Course assignment handout and supplied starter code and documentation. Course slides on TLS/Diffie-Hellman and cryptography. CERT Coordination Center, VU#864643, “SSL 3.0 and TLS 1.0 allow chosen plaintext attack in CBC modes,” https://www.kb.cert.org/vuls/id/864643/.

## Part 0: UDP and TCP-style state

1. What security properties do MiniTCP's handshake and sequence numbers have that plain UDP doesn't?
MiniTCP keeps track of the connection and uses sequence numbers to reject data that arrives out of order. UDP does not do that, but those checks still do not prove who sent a packet.
2. What are some differences between TCP and UDP?
TCP sets up a connection and tries to deliver data reliably and in order, retransmitting lost data when needed. UDP sends individual datagrams without those guarantees, so it is simpler but leaves reliability to the application.
3. Do TCP and UDP verify the authenticity of the message or the integrity of the payload?
No. TCP's checksum can catch some accidental errors, but neither TCP nor UDP provides cryptographic authentication or protects a message from deliberate changes.

## Part 1: Off-path injection

1. Why does the attack in Part 1 work?
The connection details and initial sequence numbers are known, so I can work out the sequence and acknowledgment numbers the server expects. MiniTCP does not verify who sent the packet cryptographically, so the spoofed segment is accepted.

## Part 2: TCP with sequence number randomization

1. Why is using quantities like a timestamp, process ID, or non-cryptographic pseudorandom number generator (PRNG) not a secure way to choose an initial sequence number?
Those values often follow patterns, which can make the next number easier to guess. A cryptographically secure random number generator makes its output much harder to predict.
2. For MiniTCP, what is the approximate probability that a single blind guess correctly guesses the expected sequence number?
There are 2^32 possible values, so one random guess has a 1-in-2^32 chance of being right—about 1 in 4.3 billion.
3. Why does unpredictability (like randomizing the initial sequence number) counter an off-path attack but not an on-path attack?
Randomizing the ISN makes it hard for an off-path attacker to guess the right number without seeing the handshake. An on-path attacker can just observe the handshake and track the sequence numbers.

## Part 3: On-path attack

1. Why do this attacker's elevated capabilities make the Part 2 initial sequence number strategy insufficient?
Because the on-path attacker can see the handshake and the later traffic, they can read the random ISN and keep track of the sequence numbers. Randomness helps against guessing, but not against someone watching the connection.

## Part 4: Find and exploit a real TLS 1.0 vulnerability with an LLM

1. Describe the vulnerability you exploited.
I looked into BEAST (CVE-2011-3389). The server negotiated TLS 1.0 with ECDHE-RSA-AES256-SHA, a CBC cipher, which is exactly the setup BEAST targets, since TLS 1.0 reuses the last ciphertext block as the next IV instead of using a random one. I didn't actually recover any plaintext though, so I can't say I fully exploited it.
2. Explain your exploit and what it does. For example, does it decrypt a message, forge a key, or something else? What did you see in the environment when you ran it?
I didn't get to the point of decrypting anything. My packet capture just showed repeated TLS sessions with matching packet-size patterns, which fits the kind of repeated connections a BEAST attack would need, but I never looked at what was happening at the application layer, so I have no real evidence beyond that.
3. Provide your investigation code (filenames) and the exact commands to reproduce your result.
```console
docker compose up -d tls10-server tls10-attacker tls10-client
docker compose exec tls10-attacker python3 -m pytest -q tests/test_part4_tls10.py
docker compose logs tls10-server
docker compose exec tls10-attacker sh
/usr/local/ssl/bin/openssl version
/usr/local/ssl/bin/openssl s_client -connect tls10-server:4433 -tls1
ls -la /captures/
tcpdump -r /captures/session.pcap0 -nn -v
```
These confirmed OpenSSL 1.0.1, TLS 1.0, and ECDHE-RSA-AES256-SHA, plus the repeated sessions in the capture.
4. Include a few of your prompts and responses and the resulting code, with a few sentences summarizing your strategy.
Como puedo explotar una vulnerabilidad en TLS 1.0?
Como puedo hacer un ataque BEAST?
Ayudame a leer openssl s_client / tcpdump output y lo que muestra

## Part 5: TLS 1.3 classical versus hybrid key exchange

1. Using the average of your three trials, how long did a handshake take with X25519 and with X25519MLKEM768 (the `mean_microseconds` column)? How much slower or faster is the hybrid method, in microseconds and as a percentage?
X25519 averaged 2,466.872 microseconds, while X25519MLKEM768 averaged 3,002.064 microseconds. In these runs, the hybrid handshake was about 535.192 microseconds, or 21.70%, slower.
2. How many more TLS bytes per handshake (the `total_tls_bytes` column) does the hybrid method use compared to X25519? Give the increase as a percentage.
X25519MLKEM768 used 3,935 bytes per handshake and X25519 used 1,671, so the hybrid used 2,264 more bytes—about 135.49% more.
3. What security vulnerabilities is the hybrid method intended to address? Why keep X25519?
The ML-KEM part is meant to help protect against future quantum computers that could break classical key exchange like X25519. Keeping X25519 in the hybrid gives a classical security contribution too, in case either method turns out to have a weakness.
4. Compare your three trials. How much do the handshake times and byte counts change from one trial to the next, and what could explain the differences (for example, CPU usage by other applications on your machine)?
X25519 changed by -64.154 microseconds and then -18.199; the hybrid changed by -344.485 and then +58.637. The byte counts stayed the same in all three trials, and the timing differences could come from background CPU use or normal measurement noise.

## Synthesis

Why isn’t knowing whether or not a connection uses TCP and TLS enough to determine if it's secure?
Just seeing TCP and TLS does not tell me whether a connection is actually secure. It also depends on using them correctly, checking certificates, and avoiding weak or buggy implementations.

## AI use

I used ChatGPT and Claude to understand the starter code and learn about BEAST and interpret the TLS results