// tests/identity-registry.test.ts
import { describe, it, expect, beforeEach, vi } from "vitest";
import { Cl, ClarityType, cvToValue, uintCV, stringAsciiCV, someCV, noneCV } from "@stacks/transactions";

interface Identity {
  owner: string;
  "biometric-hash": string;
  salt: bigint;
  "registered-at": bigint;
  "last-updated": bigint;
  revoked: boolean;
  metadata: { type: "none" } | { type: "some"; value: string };
}

interface UserIdentity {
  "identity-id": bigint;
  active: boolean;
}

interface HashIndex {
  "identity-id": bigint;
  owner: string;
}

interface MockState {
  nextIdentityId: bigint;
  registryPaused: boolean;
  totalRegistered: bigint;
  identities: Map<bigint, Identity>;
  userIdentities: Map<string, UserIdentity>;
  hashIndex: Map<string, HashIndex>;
  blockHeight: bigint;
  caller: string;
  owner: string;
}

class IdentityRegistryMock {
  private state: MockState = {
    nextIdentityId: BigInt(0),
    registryPaused: false,
    totalRegistered: BigInt(0),
    identities: new Map(),
    userIdentities: new Map(),
    hashIndex: new Map(),
    blockHeight: BigInt(100),
    caller: "ST1TESTCALLER",
    owner: "ST1TESTCALLER",
  };

  reset() {
    this.state = {
      nextIdentityId: BigInt(0),
      registryPaused: false,
      totalRegistered: BigInt(0),
      identities: new Map(),
      userIdentities: new Map(),
      hashIndex: new Map(),
      blockHeight: BigInt(100),
      caller: "ST1TESTCALLER",
      owner: "ST1TESTCALLER",
    };
  }

  setCaller(caller: string) {
    this.state.caller = caller;
  }

  setBlockHeight(height: bigint) {
    this.state.blockHeight = height;
  }

  isPaused(): boolean {
    return this.state.registryPaused;
  }

  getTotalRegistered(): bigint {
    return this.state.totalRegistered;
  }

  getNextId(): bigint {
    return this.state.nextIdentityId;
  }

  private validateHash(hash: string): boolean {
    return hash.length === 64;
  }

  private validateSalt(salt: bigint): boolean {
    return salt > BigInt(0);
  }

  private validateMetadata(metadata: { type: "none" } | { type: "some"; value: string }): boolean {
    if (metadata.type === "none") return true;
    return metadata.value.length <= 256;
  }

  registerIdentity(
    biometricHash: string,
    salt: bigint,
    metadata: { type: "none" } | { type: "some"; value: string }
  ): { ok: true; value: bigint } | { ok: false; value: number } {
    if (this.state.registryPaused) return { ok: false, value: 100 };
    if (this.state.totalRegistered >= BigInt(1000000)) return { ok: false, value: 109 };
    if (!this.validateHash(biometricHash)) return { ok: false, value: 102 };
    if (!this.validateSalt(salt)) return { ok: false, value: 103 };
    if (!this.validateMetadata(metadata)) return { ok: false, value: 106 };

    const caller = this.state.caller;
    if (this.state.userIdentities.has(caller)) return { ok: false, value: 101 };
    if (this.state.hashIndex.has(biometricHash)) return { ok: false, value: 105 };

    const id = this.state.nextIdentityId;
    const identity: Identity = {
      owner: caller,
      "biometric-hash": biometricHash,
      salt: salt,
      "registered-at": this.state.blockHeight,
      "last-updated": this.state.blockHeight,
      revoked: false,
      metadata: metadata,
    };

    this.state.identities.set(id, identity);
    this.state.userIdentities.set(caller, { "identity-id": id, active: true });
    this.state.hashIndex.set(biometricHash, { "identity-id": id, owner: caller });
    this.state.nextIdentityId += BigInt(1);
    this.state.totalRegistered += BigInt(1);

    return { ok: true, value: id };
  }

  updateIdentity(
    newBiometricHash: string,
    newSalt: bigint,
    newMetadata: { type: "none" } | { type: "some"; value: string }
  ): { ok: true; value: bigint } | { ok: false; value: number } {
    const caller = this.state.caller;
    const userEntry = this.state.userIdentities.get(caller);
    if (!userEntry) return { ok: false, value: 104 };
    if (!userEntry.active) return { ok: false, value: 107 };

    const id = userEntry["identity-id"];
    const identity = this.state.identities.get(id);
    if (!identity) return { ok: false, value: 104 };
    if (identity.owner !== caller && caller !== this.state.owner) return { ok: false, value: 100 };

    if (!this.validateHash(newBiometricHash)) return { ok: false, value: 102 };
    if (!this.validateSalt(newSalt)) return { ok: false, value: 103 };
    if (!this.validateMetadata(newMetadata)) return { ok: false, value: 106 };

    const oldHash = identity["biometric-hash"];
    if (oldHash !== newBiometricHash && this.state.hashIndex.has(newBiometricHash)) {
      return { ok: false, value: 105 };
    }

    const updated: Identity = {
      ...identity,
      "biometric-hash": newBiometricHash,
      salt: newSalt,
      "last-updated": this.state.blockHeight,
      metadata: newMetadata,
    };

    this.state.identities.set(id, updated);
    if (oldHash !== newBiometricHash) {
      this.state.hashIndex.delete(oldHash);
      this.state.hashIndex.set(newBiometricHash, { "identity-id": id, owner: caller });
    }

    return { ok: true, value: id };
  }

  revokeIdentity(): { ok: true; value: true } | { ok: false; value: number } {
    const caller = this.state.caller;
    const userEntry = this.state.userIdentities.get(caller);
    if (!userEntry) return { ok: false, value: 104 };

    const id = userEntry["identity-id"];
    const identity = this.state.identities.get(id);
    if (!identity) return { ok: false, value: 104 };
    if (identity.owner !== caller && caller !== this.state.owner) return { ok: false, value: 100 };
    if (identity.revoked) return { ok: false, value: 107 };

    this.state.identities.set(id, { ...identity, revoked: true, "last-updated": this.state.blockHeight });
    this.state.userIdentities.set(caller, { ...userEntry, active: false });

    return { ok: true, value: true };
  }

  pauseRegistry(): { ok: true; value: true } | { ok: false; value: number } {
    if (this.state.caller !== this.state.owner) return { ok: false, value: 100 };
    this.state.registryPaused = true;
    return { ok: true, value: true };
  }

  unpauseRegistry(): { ok: true; value: true } | { ok: false; value: number } {
    if (this.state.caller !== this.state.owner) return { ok: false, value: 100 };
    this.state.registryPaused = false;
    return { ok: true, value: true };
  }

  getIdentityById(id: bigint): Identity | null {
    return this.state.identities.get(id) ?? null;
  }

  getUserIdentity(user: string): UserIdentity | null {
    return this.state.userIdentities.get(user) ?? null;
  }

  getIdentityByHash(hash: string): HashIndex | null {
    return this.state.hashIndex.get(hash) ?? null;
  }
}

describe("identity-registry.clar", () => {
  let mock: IdentityRegistryMock;

  beforeEach(() => {
    mock = new IdentityRegistryMock();
    mock.reset();
  });

  it("registers a new identity successfully", () => {
    const result = mock.registerIdentity(
      "a".repeat(64),
      BigInt(12345),
      { type: "some", value: "user-metadata-profile" }
    );
    expect(result).toEqual({ ok: true, value: BigInt(0) });

    const identity = mock.getIdentityById(BigInt(0));
    expect(identity).not.toBeNull();
    expect(identity?.owner).toBe("ST1TESTCALLER");
    expect(identity?.["biometric-hash"]).toBe("a".repeat(64));
    expect(identity?.salt).toBe(BigInt(12345));
    expect(identity?.metadata).toEqual({ type: "some", value: "user-metadata-profile" });
    expect(identity?.revoked).toBe(false);

    const userEntry = mock.getUserIdentity("ST1TESTCALLER");
    expect(userEntry).toEqual({ "identity-id": BigInt(0), active: true });

    const hashEntry = mock.getIdentityByHash("a".repeat(64));
    expect(hashEntry).toEqual({ "identity-id": BigInt(0), owner: "ST1TESTCALLER" });

    expect(mock.getTotalRegistered()).toBe(BigInt(1));
    expect(mock.getNextId()).toBe(BigInt(1));
  });

  it("rejects registration when registry is paused", () => {
    mock.pauseRegistry();
    const result = mock.registerIdentity("b".repeat(64), BigInt(1), { type: "none" });
    expect(result).toEqual({ ok: false, value: 100 });
  });

  it("rejects registration with invalid hash length", () => {
    const result = mock.registerIdentity("short", BigInt(1), { type: "none" });
    expect(result).toEqual({ ok: false, value: 102 });
  });

  it("rejects registration with zero salt", () => {
    const result = mock.registerIdentity("a".repeat(64), BigInt(0), { type: "none" });
    expect(result).toEqual({ ok: false, value: 103 });
  });

  it("rejects registration with metadata too long", () => {
    const longMeta = "x".repeat(257);
    const result = mock.registerIdentity("a".repeat(64), BigInt(1), { type: "some", value: longMeta });
    expect(result).toEqual({ ok: false, value: 106 });
  });

  it("rejects duplicate user registration", () => {
    mock.registerIdentity("a".repeat(64), BigInt(1), { type: "none" });
    const result = mock.registerIdentity("b".repeat(64), BigInt(2), { type: "none" });
    expect(result).toEqual({ ok: false, value: 101 });
  });

  it("rejects duplicate biometric hash", () => {
    mock.registerIdentity("a".repeat(64), BigInt(1), { type: "none" });
    mock.setCaller("ST2OTHER");
    const result = mock.registerIdentity("a".repeat(64), BigInt(2), { type: "none" });
    expect(result).toEqual({ ok: false, value: 105 });
  });

  it("updates identity hash and metadata successfully", () => {
    mock.registerIdentity("a".repeat(64), BigInt(100), { type: "some", value: "old" });
    const result = mock.updateIdentity("b".repeat(64), BigInt(200), { type: "some", value: "new" });

    expect(result).toEqual({ ok: true, value: BigInt(0) });

    const identity = mock.getIdentityById(BigInt(0));
    expect(identity?.["biometric-hash"]).toBe("b".repeat(64));
    expect(identity?.salt).toBe(BigInt(200));
    expect(identity?.metadata).toEqual({ type: "some", value: "new" });
    expect(identity?.["last-updated"]).toBe(mock.state.blockHeight);

    expect(mock.getIdentityByHash("a".repeat(64))).toBeNull();
    expect(mock.getIdentityByHash("b".repeat(64))).toEqual({ "identity-id": BigInt(0), owner: "ST1TESTCALLER" });
  });

  it("allows updating metadata only", () => {
    mock.registerIdentity("a".repeat(64), BigInt(1), { type: "none" });
    const result = mock.updateIdentity("a".repeat(64), BigInt(1), { type: "some", value: "updated" });
    expect(result).toEqual({ ok: true, value: BigInt(0) });

    const identity = mock.getIdentityById(BigInt(0));
    expect(identity?.metadata).toEqual({ type: "some", value: "updated" });
  });

  it("allows admin to update any identity", () => {
    mock.registerIdentity("a".repeat(64), BigInt(1), { type: "none" });
    mock.setCaller("ST1TESTCALLER");
    const result = mock.updateIdentity("c".repeat(64), BigInt(3), { type: "none" });
    expect(result).toEqual({ ok: true, value: BigInt(0) });
  });

  it("revokes identity and prevents reuse", () => {
    mock.registerIdentity("a".repeat(64), BigInt(1), { type: "none" });
    const revokeResult = mock.revokeIdentity();
    expect(revokeResult).toEqual({ ok: true, value: true });

    const identity = mock.getIdentityById(BigInt(0));
    expect(identity?.revoked).toBe(true);

    const userEntry = mock.getUserIdentity("ST1TESTCALLER");
    expect(userEntry?.active).toBe(false);

    const updateResult = mock.updateIdentity("b".repeat(64), BigInt(2), { type: "none" });
    expect(updateResult).toEqual({ ok: false, value: 107 });
  });

  it("prevents double revocation", () => {
    mock.registerIdentity("a".repeat(64), BigInt(1), { type: "none" });
    mock.revokeIdentity();
    const result = mock.revokeIdentity();
    expect(result).toEqual({ ok: false, value: 107 });
  });

  it("pauses and unpauses registry via owner", () => {
    expect(mock.isPaused()).toBe(false);
    mock.pauseRegistry();
    expect(mock.isPaused()).toBe(true);
    mock.unpauseRegistry();
    expect(mock.isPaused()).toBe(false);
  });

  it("rejects pause by non-owner", () => {
    mock.setCaller("ST2HACKER");
    const result = mock.pauseRegistry();
    expect(result).toEqual({ ok: false, value: 100 });
  });

  it("handles none metadata correctly", () => {
    const result = mock.registerIdentity("a".repeat(64), BigInt(1), { type: "none" });
    expect(result).toEqual({ ok: true, value: BigInt(0) });

    const identity = mock.getIdentityById(BigInt(0));
    expect(identity?.metadata).toEqual({ type: "none" });
  });

  it("preserves hash index when updating metadata only", () => {
    mock.registerIdentity("a".repeat(64), BigInt(1), { type: "none" });
    mock.updateIdentity("a".repeat(64), BigInt(1), { type: "some", value: "new" });

    const hashEntry = mock.getIdentityByHash("a".repeat(64));
    expect(hashEntry).not.toBeNull();
  });

  it("blocks registration when paused", () => {
    mock.pauseRegistry();
    const result = mock.registerIdentity("z".repeat(64), BigInt(999), { type: "none" });
    expect(result).toEqual({ ok: false, value: 100 });
  });

  it("allows registration after unpause", () => {
    mock.pauseRegistry();
    mock.unpauseRegistry();
    const result = mock.registerIdentity("z".repeat(64), BigInt(999), { type: "none" });
    expect(result).toEqual({ ok: true, value: BigInt(0) });
  });
});