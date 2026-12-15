# EDHOC initiator (Linux)

A CoAP client that runs EDHOC as initiator with a responder on `127.0.0.1:5683`. Use it with [../responder](../responder).

The sample builds cantcoap (CoAP) and the library's dependencies from
`externals/`, see [linux_sample.cmake](../../linux_sample.cmake).

## Build and run

```sh
cmake -S . -B build
cmake --build build
./build/initiator
```

Start the responder first.
