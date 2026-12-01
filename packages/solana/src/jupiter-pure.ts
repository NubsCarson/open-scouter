//@ backend dafny
import {
  isQualifiedRoute,
  legsSplitValid,
  minimumOutputCeil,
  simulationDeltasValid,
  type RouteDiscriminator,
  type WhirlpoolVariant,
} from "../gen/solana.ts";

export const ROUTE_V2_DISC_0 = 0xbb;
export const ROUTE_V2_DISC_1 = 0x64;
export const ROUTE_V2_DISC_2 = 0xfa;
export const ROUTE_V2_DISC_3 = 0xcc;
export const ROUTE_V2_DISC_4 = 0x31;
export const ROUTE_V2_DISC_5 = 0xc4;
export const ROUTE_V2_DISC_6 = 0xaf;
export const ROUTE_V2_DISC_7 = 0x14;
export const ROUTE_V2_HEADER_SIZE = 26;
export const ROUTE_V2_PREFIX_SIZE = 34;
export const WHIRLPOOL_V1_VARIANT = 17;
export const WHIRLPOOL_V2_VARIANT = 47;

//@ pure
export function isByte(value: number): boolean {
  //@ ensures \result === (value >= 0 && value < 256)
  return value >= 0 && value < 256;
}

//@ pure
export function readU16Le(data: number[], offset: number): number {
  //@ requires offset >= 0 && offset + 2 <= data.length
  //@ requires isByte(data[offset]) && isByte(data[offset + 1])
  //@ ensures \result === data[offset] + data[offset + 1] * 256
  //@ ensures \result >= 0 && \result < 65536
  return data[offset] + data[offset + 1] * 256;
}

//@ pure
export function readU32Le(data: number[], offset: number): number {
  //@ requires offset >= 0 && offset + 4 <= data.length
  //@ requires isByte(data[offset]) && isByte(data[offset + 1]) && isByte(data[offset + 2]) && isByte(data[offset + 3])
  //@ ensures \result >= 0
  return (
    data[offset] +
    data[offset + 1] * 256 +
    data[offset + 2] * 65536 +
    data[offset + 3] * 16777216
  );
}

//@ pure
export function hasRouteV2Discriminator(data: number[]): boolean {
  //@ ensures \result === (data.length >= 8 && data[0] === 0xbb && data[1] === 0x64 && data[2] === 0xfa && data[3] === 0xcc && data[4] === 0x31 && data[5] === 0xc4 && data[6] === 0xaf && data[7] === 0x14)
  return (
    data.length >= 8 &&
    data[0] === ROUTE_V2_DISC_0 &&
    data[1] === ROUTE_V2_DISC_1 &&
    data[2] === ROUTE_V2_DISC_2 &&
    data[3] === ROUTE_V2_DISC_3 &&
    data[4] === ROUTE_V2_DISC_4 &&
    data[5] === ROUTE_V2_DISC_5 &&
    data[6] === ROUTE_V2_DISC_6 &&
    data[7] === ROUTE_V2_DISC_7
  );
}

//@ pure
export function classifyDiscriminator(data: number[]): RouteDiscriminator {
  //@ ensures (\result === "RouteV2") === hasRouteV2Discriminator(data)
  return hasRouteV2Discriminator(data) ? "RouteV2" : "UnsupportedDiscriminator";
}

//@ pure
export function classifyWhirlpoolVariant(variantByte: number): WhirlpoolVariant {
  //@ ensures isQualifiedWhirlpoolVariant(\result) === (variantByte === 17 || variantByte === 47)
  if (variantByte === WHIRLPOOL_V1_VARIANT) return "WhirlpoolV1";
  if (variantByte === WHIRLPOOL_V2_VARIANT) return "WhirlpoolV2";
  return "UnsupportedVenue";
}

//@ pure
export function computeMinimumOutputCeil(quotedOutput: number, slippageBps: number): number {
  //@ requires quotedOutput > 0 && slippageBps >= 0 && slippageBps < 10000
  //@ ensures \result === minimumOutputCeil(quotedOutput, slippageBps)
  //@ ensures \result >= 1 && \result <= quotedOutput
  //@ ensures \result * 10000 >= quotedOutput * (10000 - slippageBps)
  return minimumOutputCeil(quotedOutput, slippageBps);
}

//@ pure
export function legByteLength(variantByte: number): number {
  //@ requires variantByte === 17 || variantByte === 47
  //@ ensures \result === 6 || \result === 7
  return variantByte === WHIRLPOOL_V2_VARIANT ? 7 : 6;
}

//@ pure
export function isValidSingleLegSlice(data: number[], offset: number): boolean {
  //@ requires offset >= 0 && offset <= data.length
  if (offset + 6 > data.length) return false;
  const variant = data[offset];
  const direction = data[offset + 1];
  if (variant !== WHIRLPOOL_V1_VARIANT && variant !== WHIRLPOOL_V2_VARIANT) return false;
  if (direction !== 0 && direction !== 1) return false;
  if (variant === WHIRLPOOL_V2_VARIANT) {
    if (offset + 7 > data.length) return false;
    if (data[offset + 2] !== 0) return false;
    if (!isByte(data[offset + 3]) || !isByte(data[offset + 4])) return false;
    const bps = readU16Le(data, offset + 3);
    const src = data[offset + 5];
    const dst = data[offset + 6];
    return bps > 0 && src !== dst;
  }
  if (!isByte(data[offset + 2]) || !isByte(data[offset + 3])) return false;
  const bps = readU16Le(data, offset + 2);
  const src = data[offset + 4];
  const dst = data[offset + 5];
  return bps > 0 && src !== dst;
}

//@ pure
export function headerFieldsAreBytes(data: number[]): boolean {
  //@ requires data.length >= 34
  //@ ensures \result === (isByte(data[24]) && isByte(data[25]) && isByte(data[26]) && isByte(data[27]) && isByte(data[28]) && isByte(data[29]) && isByte(data[30]) && isByte(data[31]) && isByte(data[32]) && isByte(data[33]))
  return (
    isByte(data[24]) &&
    isByte(data[25]) &&
    isByte(data[26]) &&
    isByte(data[27]) &&
    isByte(data[28]) &&
    isByte(data[29]) &&
    isByte(data[30]) &&
    isByte(data[31]) &&
    isByte(data[32]) &&
    isByte(data[33])
  );
}

//@ pure
export function verifyQualifiedRouteBytes(
  data: number[],
  inputAmount: number,
  quotedOutput: number,
  provenanceValid: boolean,
  hasExtraInstructions: boolean,
): boolean {
  //@ ensures \result ==> (data.length >= 34 && hasRouteV2Discriminator(data) && provenanceValid && !hasExtraInstructions && inputAmount > 0 && quotedOutput > 0)
  if (data.length < ROUTE_V2_PREFIX_SIZE) return false;
  const disc = classifyDiscriminator(data);
  if (disc !== "RouteV2") return false;
  if (!headerFieldsAreBytes(data)) return false;
  const slippage = readU16Le(data, 24);
  const platformFee = readU16Le(data, 26);
  const positiveSlippage = readU16Le(data, 28);
  const legCount = readU32Le(data, 30);
  if (legCount === 1) {
    if (!isValidSingleLegSlice(data, ROUTE_V2_PREFIX_SIZE)) return false;
    const v1Byte = data[ROUTE_V2_PREFIX_SIZE];
    const len1 = legByteLength(v1Byte);
    if (ROUTE_V2_PREFIX_SIZE + len1 !== data.length) return false;
    const fieldsOffset1 = ROUTE_V2_PREFIX_SIZE + (v1Byte === WHIRLPOOL_V2_VARIANT ? 3 : 2);
    const bps1 = readU16Le(data, fieldsOffset1);
    const in1 = data[fieldsOffset1 + 2];
    const out1 = data[fieldsOffset1 + 3];
    const v1 = classifyWhirlpoolVariant(v1Byte);
    return isQualifiedRoute(
      disc,
      true,
      inputAmount,
      quotedOutput,
      slippage,
      platformFee,
      positiveSlippage,
      1,
      v1,
      bps1,
      in1,
      out1,
      "UnsupportedVenue",
      0,
      0,
      0,
      provenanceValid,
      hasExtraInstructions,
    );
  }
  if (legCount === 2) {
    if (!isValidSingleLegSlice(data, ROUTE_V2_PREFIX_SIZE)) return false;
    const v1Byte = data[ROUTE_V2_PREFIX_SIZE];
    const len1 = legByteLength(v1Byte);
    const secondOffset = ROUTE_V2_PREFIX_SIZE + len1;
    if (secondOffset > data.length) return false;
    if (!isValidSingleLegSlice(data, secondOffset)) return false;
    const v2Byte = data[secondOffset];
    const len2 = legByteLength(v2Byte);
    if (secondOffset + len2 !== data.length) return false;
    const fieldsOffset1 = ROUTE_V2_PREFIX_SIZE + (v1Byte === WHIRLPOOL_V2_VARIANT ? 3 : 2);
    const fieldsOffset2 = secondOffset + (v2Byte === WHIRLPOOL_V2_VARIANT ? 3 : 2);
    const bps1 = readU16Le(data, fieldsOffset1);
    const in1 = data[fieldsOffset1 + 2];
    const out1 = data[fieldsOffset1 + 3];
    const bps2 = readU16Le(data, fieldsOffset2);
    const in2 = data[fieldsOffset2 + 2];
    const out2 = data[fieldsOffset2 + 3];
    const v1 = classifyWhirlpoolVariant(v1Byte);
    const v2 = classifyWhirlpoolVariant(v2Byte);
    return (
      legsSplitValid(2, v1, bps1, in1, out1, v2, bps2, in2, out2) &&
      isQualifiedRoute(
        disc,
        true,
        inputAmount,
        quotedOutput,
        slippage,
        platformFee,
        positiveSlippage,
        2,
        v1,
        bps1,
        in1,
        out1,
        v2,
        bps2,
        in2,
        out2,
        provenanceValid,
        hasExtraInstructions,
      )
    );
  }
  return false;
}

//@ pure
export function verifySimulationAccounting(
  isSolToUsdc: boolean,
  inputAmount: number,
  minOut: number,
  priorityFee: number,
  rentRefund: number,
  solDelta: number,
  usdcDelta: number,
  wsolClosed: boolean,
): boolean {
  //@ ensures \result ==> (inputAmount > 0 && minOut > 0 && wsolClosed)
  return simulationDeltasValid(
    isSolToUsdc ? "SolToUsdc" : "UsdcToSol",
    inputAmount,
    minOut,
    priorityFee,
    rentRefund,
    solDelta,
    usdcDelta,
    wsolClosed,
  );
}
