import assert from "node:assert/strict";
import test from "node:test";
import { base64 } from "@scure/base";
import { buildAttestation, buildRevocation, parseSubjectCode, signAttestation, signRevocation, subjectCode, subjectFingerprint } from "../../src/adapters/in-person-attestation.ts";
import type { EligibilityBasis } from "../../src/shared/seams.ts";
import { authenticatedRequest, errorMessage } from "../../web/src/common.ts";
import { adopterKey, attestorKeys, municipalityId, policyVersion, setup, subject } from "../issuer/fixtures.ts";
import { identityCommitment } from "../../src/vote/hash.ts";

const clientBasis: EligibilityBasis = { residence: "main_residence", minimumAgeYears: 16, nationality: "any", localityScope: null };
test("subject code round trip and strict rejection including wrong municipality", () => {
  const code = subjectCode(municipalityId, subject);
  assert.deepEqual(parseSubjectCode(code, municipalityId), { municipalityId, subjectPubkey: subject });
  assert.equal(subjectFingerprint("12345678" + "a".repeat(48) + "90abcdef"), "1234 5678 … 90ab cdef");
  for (const invalid of [code.replace("stadtstack-participation", "stadtstack"), code.replace("/v1/", "/v2/"), code.replace(municipalityId, "other-town"), code.replace(subject, subject.toUpperCase()), code.slice(0, -1), `${code}/extra`, ` ${code}`, `${code}\n`, code.replace(municipalityId, "bad_town")]) assert.throws(() => parseSubjectCode(invalid, municipalityId), /subject_code_invalid/u);
  assert.throws(() => subjectCode("Bad-town", subject), /subject_code_invalid/u);
  assert.throws(() => subjectFingerprint(subject.toUpperCase()), /subject_code_invalid/u);
});

test("client-built K attestations and revocations pass real HTTP/adapter and change eligibility", async (t) => {
  const fixture = setup(100); t.after(() => fixture.db.close());
  for (let index = 0; index < 2; index++) {
    const core = buildAttestation({ municipalityId, policyVersion, subjectPubkey: subject, attestorId: `attestor-${index}`, attestedAt: 100, basis: clientBasis, documentKinds: ["identity_card", "residence_register"] });
    const response = await fixture.handler(new Request("https://eligibility.example/v1/attestations", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(signAttestation(attestorKeys[index]!, core)) }));
    assert.equal(response.status, 201);
    const decision = await fixture.adapter.check({ municipalityId, policyVersion, subjectPubkey: subject, now: 100, purpose: { kind: "commitment_enrollment", commitment: identityCommitment(1n) }, requestId: "a".repeat(64), evidence: null, signal: new AbortController().signal });
    assert.equal(decision.state, index === 0 ? "inactive" : "active");
  }
  for (let index = 0; index < 2; index++) {
    const core = buildRevocation({ municipalityId, policyVersion, subjectPubkey: subject, attestorId: `attestor-${index}`, revokedAt: 100 });
    const response = await fixture.handler(new Request("https://eligibility.example/v1/attestation-revocations", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(signRevocation(attestorKeys[index]!, core)) }));
    assert.equal(response.status, 201);
  }
  const revoked = await fixture.adapter.recheck({ municipalityId, policyVersion, subjectPubkey: subject, evidenceRef: subject, now: 100, signal: new AbortController().signal });
  assert.deepEqual(revoked, { state: "inactive", reason: "revoked" });
});

test("browser NIP-98 builder binds POST bytes and GET without payload accepted by issuer", async (t) => {
  const fixture = setup(100); t.after(() => fixture.db.close());
  for (let index = 0; index < 2; index++) fixture.adapter.recordAttestation(signAttestation(attestorKeys[index]!, buildAttestation({ municipalityId, policyVersion, subjectPubkey: subject, attestorId: `attestor-${index}`, attestedAt: 100, basis: clientBasis, documentKinds: ["identity_card"] })), 100);
  const body = { identityCommitment: identityCommitment(42n), evidence: null };
  const init = authenticatedRequest(fixture.policy.publicBaseUrl, "/v1/identity-commitments", "POST", adopterKey, body, 100);
  const request = new Request(fixture.policy.publicBaseUrl + "/v1/identity-commitments", init);
  assert.equal(request.credentials, "omit"); assert.equal(request.cache, "no-store"); assert.equal(request.redirect, "error");
  const response = await fixture.handler(request); assert.equal(response.status, 201);
  const getInit = authenticatedRequest(fixture.policy.publicBaseUrl, "/v1/eligibility/me", "GET", adopterKey, undefined, 100);
  assert.equal(getInit.body, undefined);
  const headers = new Headers(getInit.headers);
  const event = JSON.parse(new TextDecoder().decode(base64.decode(headers.get("authorization")!.slice(6)))) as { tags: string[][] };
  assert.deepEqual(event.tags, [["u", fixture.policy.publicBaseUrl + "/v1/eligibility/me"], ["method", "GET"]]);
  const getResponse = await fixture.handler(new Request(fixture.policy.publicBaseUrl + "/v1/eligibility/me", getInit));
  assert.equal(getResponse.status, 200);
  const data = await getResponse.json() as { subjectPubkey: string; eligibility: { state: string }; enrollment: { identityCommitment: string } };
  assert.equal(data.subjectPubkey, subject); assert.equal(data.eligibility.state, "active"); assert.equal(data.enrollment.identityCommitment, body.identityCommitment);
});

test("unknown backend errors do not disclose sensitive server detail to citizens", () => {
  const detail = "unknown sensitive backend failure: credential=private-value";
  const message = errorMessage(new Error(detail));
  assert.equal(message.includes(detail), false);
  assert.equal(message.includes("private-value"), false);
});
