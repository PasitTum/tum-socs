# Live kernel eBPF test image: .NET 8 SDK + bpftrace 0.20 (Ubuntu 24.04). See docs/development/TESTING.md.
FROM mcr.microsoft.com/dotnet/sdk:8.0-noble
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq bpftrace >/dev/null && rm -rf /var/lib/apt/lists/*
