import type { NetworkSenderSelection } from "./guard-api";

export const noteByteLimit = 32 * 1024;
const relayContextByteLimit = 60 * 1024;
const encoder = new TextEncoder();

export function noteSize(text: string, sender?: NetworkSenderSelection) {
  const size = encoder.encode(text).length;
  if (size > noteByteLimit) return { size, fits: false };
  // Mirror context_documents.rs before adding the nonce, authentication tag
  // and base64 expansion. Only named notes use the signed profile wrapper.
  const documents = [{ id: "x".repeat(105), text, start_line: 1 }];
  const content = sender ? { sender_v1: { name: sender.name, profile_tag: "a".repeat(64) }, documents } : documents;
  const sealedBytes = encoder.encode(JSON.stringify(content)).length + 12 + 16;
  return { size, fits: Math.ceil(sealedBytes / 3) * 4 + 1024 <= relayContextByteLimit };
}
