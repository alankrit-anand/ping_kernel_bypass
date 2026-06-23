CXX      ?= g++
CXXSTD   ?= -std=c++20
WARN     := -Wall -Wextra -Wshadow
CXXFLAGS ?= $(CXXSTD) $(WARN) -O2 -g
CXXFLAGS += -Isrc

TARGET   := ping_kb
SRCDIR   := src
BUILDDIR := build

SRCS    := $(wildcard $(SRCDIR)/*.cpp)
HEADERS := $(wildcard $(SRCDIR)/*.hpp)
OBJS    := $(patsubst $(SRCDIR)/%.cpp,$(BUILDDIR)/%.o,$(SRCS))
DEPS    := $(OBJS:.o=.d)

CLANG_FORMAT ?= clang-format

.PHONY: all clean format format-check

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CXX) $(CXXFLAGS) -o $@ $^

$(BUILDDIR)/%.o: $(SRCDIR)/%.cpp | $(BUILDDIR)
	$(CXX) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILDDIR):
	mkdir -p $(BUILDDIR)

-include $(DEPS)

clean:
	rm -rf $(BUILDDIR) $(TARGET)

# Reformat all sources in place using the rules in .clang-format.
format:
	$(CLANG_FORMAT) -i --style=file $(SRCS) $(HEADERS)

# Fail if anything is not formatted (handy for CI / pre-commit).
format-check:
	$(CLANG_FORMAT) --dry-run -Werror --style=file $(SRCS) $(HEADERS)
