// SPDX-License-Identifier: LGPL-3.0-or-later
#include "TestHarness.h"

#include "core/ByteBuffer.h"
#include "core/Frame.h"

using namespace s7cp::core;

TEST_CASE(frame_single_chunk_header_and_trailer) {
    std::vector<uint8_t> payload = {0x31, 0xaa, 0xbb, 0xcc};
    ByteWriter w;
    frame::serialize(w, frame::Version::V2, payload, /*maxChunk=*/960);
    const auto& b = w.data();
    // header 0x72|ver|len(2) + payload + trailer 0x72|ver|0000
    CHECK_EQ(b.size(), size_t(4 + payload.size() + 4));
    CHECK_EQ(b[0], uint8_t(0x72));
    CHECK_EQ(b[1], uint8_t(frame::Version::V2));
    CHECK_EQ(b[2], uint8_t(0x00));
    CHECK_EQ(b[3], uint8_t(payload.size()));
    // trailer
    CHECK_EQ(b[b.size() - 4], uint8_t(0x72));
    CHECK_EQ(b[b.size() - 3], uint8_t(frame::Version::V2));
}

TEST_CASE(frame_reassemble_single) {
    std::vector<uint8_t> payload = {0x32, 0x01, 0x02, 0x03};
    ByteWriter w;
    frame::serialize(w, frame::Version::V2, payload, 960);

    frame::Reassembler reasm;
    std::vector<uint8_t> pdu;
    bool done = reasm.feed(w.data().data(), w.data().size(), pdu);
    CHECK(done);
    // Reassembled stream begins with the protocol-version byte, then payload.
    CHECK_EQ(pdu.size(), payload.size() + 1);
    CHECK_EQ(pdu[0], uint8_t(frame::Version::V2));
    CHECK_EQ(pdu[1], uint8_t(0x32));
    CHECK_EQ(pdu[4], uint8_t(0x03));
}

TEST_CASE(frame_chunks_one_buffer_per_tpdu) {
    // serializeChunks must emit one self-contained buffer per fragment, with
    // the trailer riding in the last one only.
    std::vector<uint8_t> payload;
    for (int i = 0; i < 250; ++i) payload.push_back(static_cast<uint8_t>(i));
    auto chunks = frame::serializeChunks(frame::Version::V2, payload, 100);
    CHECK_EQ(chunks.size(), size_t(3)); // 100 + 100 + 50
    CHECK_EQ(chunks[0].size(), size_t(4 + 100));
    CHECK_EQ(chunks[1].size(), size_t(4 + 100));
    CHECK_EQ(chunks[2].size(), size_t(4 + 50 + 4)); // + trailer
    CHECK_EQ(chunks[2][chunks[2].size() - 2], uint8_t(0x00));
    CHECK_EQ(chunks[2][chunks[2].size() - 1], uint8_t(0x00));
}

TEST_CASE(frame_reassemble_trailer_only_tpdu) {
    // A trailer that arrives as its own TPDU must complete the PDU instead of
    // hanging the reassembly (regression: size_t underflow in the length check).
    std::vector<uint8_t> payload = {0x32, 0x11, 0x22};
    frame::Reassembler reasm;
    std::vector<uint8_t> pdu;
    std::vector<uint8_t> dataChunk = {0x72, 0x02, 0x00, 0x03, 0x32, 0x11, 0x22};
    std::vector<uint8_t> trailer = {0x72, 0x02, 0x00, 0x00};
    CHECK(!reasm.feed(dataChunk.data(), dataChunk.size(), pdu));
    CHECK(reasm.feed(trailer.data(), trailer.size(), pdu));
    CHECK_EQ(pdu.size(), payload.size() + 1);
    CHECK_EQ(pdu[0], uint8_t(0x02));
    CHECK_EQ(pdu[1], uint8_t(0x32));
    CHECK_EQ(pdu[3], uint8_t(0x22));
}

TEST_CASE(frame_system_event_does_not_corrupt_in_progress_pdu) {
    // An async SystemEvent interleaved mid-fragmentation is emitted standalone;
    // the in-progress accumulation must survive it.
    frame::Reassembler reasm;
    std::vector<uint8_t> pdu;
    std::vector<uint8_t> frag1 = {0x72, 0x02, 0x00, 0x02, 0xaa, 0xbb};
    std::vector<uint8_t> sysEvent = {0x72, 0xfe, 0x00, 0x02, 0x01, 0x02};
    std::vector<uint8_t> frag2 = {0x72, 0x02, 0x00, 0x01, 0xcc, 0x72, 0x02, 0x00, 0x00};
    CHECK(!reasm.feed(frag1.data(), frag1.size(), pdu));
    CHECK(reasm.feed(sysEvent.data(), sysEvent.size(), pdu));
    CHECK_EQ(pdu.size(), size_t(3));
    CHECK_EQ(pdu[0], uint8_t(0xfe));
    CHECK(reasm.feed(frag2.data(), frag2.size(), pdu));
    CHECK_EQ(pdu.size(), size_t(4)); // proto byte + aa bb cc
    CHECK_EQ(pdu[1], uint8_t(0xaa));
    CHECK_EQ(pdu[3], uint8_t(0xcc));
}

TEST_CASE(frame_truncated_system_event_throws) {
    // Regression: the SystemEvent branch must bounds-check dataLen before
    // copying (previously an out-of-bounds read).
    frame::Reassembler reasm;
    std::vector<uint8_t> pdu;
    std::vector<uint8_t> bad = {0x72, 0xfe, 0x40, 0x00}; // claims 16 KB, has 0
    bool threw = false;
    try {
        reasm.feed(bad.data(), bad.size(), pdu);
    } catch (const s7cp::S7cpException&) {
        threw = true;
    }
    CHECK(threw);
}

TEST_CASE(frame_opcode_of_the_pdu_in_progress) {
    frame::Reassembler reasm;
    std::vector<uint8_t> pdu;
    const std::vector<uint8_t> part = {0x72, 0x02, 0x00, 0x02, 0x33, 0xaa};
    const std::vector<uint8_t> trailer = {0x72, 0x02, 0x00, 0x00};
    CHECK_EQ(reasm.opcode(), uint8_t(0));
    CHECK(!reasm.feed(part.data(), part.size(), pdu));
    CHECK_EQ(reasm.opcode(), uint8_t(0x33));
    CHECK(reasm.feed(trailer.data(), trailer.size(), pdu));
    CHECK_EQ(reasm.opcode(), uint8_t(0));
}

TEST_CASE(frame_endless_pdu_throws) {
    // A PDU whose trailer never comes must not fill the memory.
    frame::Reassembler reasm;
    std::vector<uint8_t> pdu;
    std::vector<uint8_t> part(4 + 0xffff);
    part[0] = 0x72;
    part[1] = 0x02;
    part[2] = part[3] = 0xff;
    size_t size = 0;
    bool threw = false;
    while (!threw && size <= frame::kMaxMessage) {
        try {
            CHECK(!reasm.feed(part.data(), part.size(), pdu));
            size += 0xffff;
        } catch (const s7cp::S7cpException& e) {
            threw = e.error() == s7cp::Error::ProtocolError;
            if (!threw) throw;
        }
    }
    CHECK(threw);
    CHECK(size > frame::kMaxMessage / 2);
}

TEST_CASE(frame_fragmented_roundtrip) {
    // Payload larger than maxChunk forces multiple header+data chunks with the
    // trailer only in the last; the reassembler must stitch them back.
    std::vector<uint8_t> payload;
    for (int i = 0; i < 2500; ++i) payload.push_back(static_cast<uint8_t>(i));

    ByteWriter w;
    const size_t maxChunk = 960;
    frame::serialize(w, frame::Version::V3, payload, maxChunk);

    // Split the serialized stream back into TPDU-sized pieces the way the COTP
    // layer would deliver them: each header+data (+trailer on the last) chunk.
    frame::Reassembler reasm;
    std::vector<uint8_t> pdu;
    const auto& b = w.data();
    size_t off = 0;
    bool done = false;
    while (off < b.size()) {
        uint16_t dataLen = (uint16_t(b[off + 2]) << 8) | b[off + 3];
        size_t chunk = 4 + dataLen;
        bool last = (off + chunk + 4 <= b.size()) && b[off + chunk] == 0x72 &&
                    (off + chunk + 4 == b.size());
        size_t tpduLen = last ? chunk + 4 : chunk;
        done = reasm.feed(b.data() + off, tpduLen, pdu);
        off += tpduLen;
    }
    CHECK(done);
    CHECK_EQ(pdu.size(), payload.size() + 1); // + protocol-version byte
    CHECK_EQ(pdu[0], uint8_t(frame::Version::V3));
    for (size_t i = 0; i < payload.size(); ++i)
        CHECK_EQ(pdu[i + 1], payload[i]);
}
