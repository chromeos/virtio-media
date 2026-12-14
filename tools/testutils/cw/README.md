# Run e2e tests in containers

Steps to run the e2e tests locally with rootless podman. All commands must be
run from the root of the `virtio-media` repository.

## Set the relevant permissions

```
sudo usermod -aG kvm $USER
```

## Build the image

```
podman build \
  --file "tools/testutils/cw/Containerfile" \
  --tag "virtio-media-e2etest:latest" \
  .
```

## Run the container

```
podman run --name tester \
  -d \
  --device=/dev/kvm:/dev/kvm:rwm \
  virtio-media-e2etest:latest
```

## Run the test

Check that `/dev/kvm` is a character device and can be opened read/write:

```
podman exec tester bash -c 'test -c /dev/kvm && exec 3<>/dev/kvm'
```

## Clean up

```
podman rm -f -t 0 tester
```
