DNSTESTER_IMAGE ?= "ghcr.io/inspektor-gadget/dnstester:main"
CONTAINER_RUNTIME ?= docker

# build
build:
	make -C $(shell pwd)/../../.. ig


# test

TEST_TARGETS = \
	test-containerd \
	test-docker

.PHONY: test-all
test-all: $(TEST_TARGETS)

test: test-$(CONTAINER_RUNTIME)

# The variables that choose the gadget images are passed on to the tests,
# which run as root.
GADGET_ENV = GADGET_REPOSITORY,GADGET_TAG,GADGET_INSECURE_REGISTRY,IG_VERIFY_IMAGE,IG_PUBLIC_KEY

# INTEGRATION_TESTS_PARAMS can be used to pass additional parameters locally e.g
# INTEGRATION_TESTS_PARAMS="-test.run TestFilterByContainerName" make -C integration/ig/non-k8s test-docker
test-%: build
	cp ../../../ig-linux-amd64 ig
	go test -c -o ./ig-docker-integration.test ./...
	sudo --preserve-env=$(GADGET_ENV) ./ig-docker-integration.test -test.v -test.timeout 30m -integration -runtime $* -dnstester-image $(DNSTESTER_IMAGE) $${INTEGRATION_TESTS_PARAMS}
	rm -f ./ig-docker-integration.test ./ig
