CXX := c++
CPPFLAGS := -Isrc
CXXFLAGS := -std=c++20 -O2 -g -Wall -Wextra -Wpedantic
LDFLAGS := -pthread
LDLIBS := -lpcap

BUILD_DIR := build
TARGET := $(BUILD_DIR)/dpi
SOURCES := src/main.cpp src/pcap_reader.cpp src/packet.cpp src/protocol.cpp src/flow.cpp src/rules.cpp
OBJECTS := $(patsubst src/%.cpp,$(BUILD_DIR)/%.o,$(SOURCES))
DEPENDENCIES := $(OBJECTS:.o=.d)
SAN_TARGET := $(BUILD_DIR)/sanitize/dpi
SAN_OBJECTS := $(patsubst src/%.cpp,$(BUILD_DIR)/sanitize/%.o,$(SOURCES))
SAN_FLAGS := -fsanitize=address,undefined -fno-omit-frame-pointer
FIXTURE := $(BUILD_DIR)/fixtures/sample.pcap

.PHONY: all fixture test sanitize clean

all: $(TARGET)

$(TARGET): $(OBJECTS)
	$(CXX) $(LDFLAGS) $^ $(LDLIBS) -o $@

$(BUILD_DIR)/%.o: src/%.cpp | $(BUILD_DIR)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILD_DIR):
	mkdir -p $@

$(FIXTURE): tests/generate_fixture.py
	mkdir -p $(dir $@)
	python3 $< $@

fixture: $(FIXTURE)

test: $(TARGET) $(FIXTURE)
	python3 tests/test_smoke.py $(TARGET) $(FIXTURE)

$(SAN_TARGET): $(SAN_OBJECTS)
	$(CXX) $(LDFLAGS) $(SAN_FLAGS) $^ $(LDLIBS) -o $@

$(BUILD_DIR)/sanitize/%.o: src/%.cpp
	mkdir -p $(dir $@)
	$(CXX) $(CPPFLAGS) -std=c++20 -O1 -g -Wall -Wextra -Wpedantic $(SAN_FLAGS) -c $< -o $@

sanitize: $(SAN_TARGET) $(FIXTURE)
	python3 tests/test_smoke.py $(SAN_TARGET) $(FIXTURE)

clean:
	rm -rf $(BUILD_DIR)

-include $(DEPENDENCIES)
