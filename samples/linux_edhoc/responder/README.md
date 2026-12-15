# EDHOC responder (Linux)

A CoAP server that runs EDHOC as responder at `/.well-known/edhoc` on `127.0.0.1:5683`. Use it with [../initiator](../initiator).

The sample builds cantcoap (CoAP) and the library's dependencies from
`externals/`, see [linux_sample.cmake](../../linux_sample.cmake).

## Build and run

```sh
cmake -S . -B build
cmake --build build
./build/responder
```

Start it before the initiator.
