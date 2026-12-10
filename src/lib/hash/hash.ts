import { HASH_BYTES_LENGTH, FIELD_SIZE } from '../../constants';
import {
  bytesEqual,
  swapEndianness,
  bytes2Hex,
  bytes2BinaryString,
  bigIntToUINT8Array
} from '../utils';
import { Bytes, IHash, Siblings } from '../../types';
import { Hex, poseidon } from '@iden3/js-crypto';
import { keccak256 } from '@ethersproject/keccak256';
import { AbiCoder } from '@ethersproject/abi';

/**
 * The hash function of a tree, and the range of the values it takes.
 *
 * Poseidon (over the scalar field of BN254) and Keccak256 are built in. For any
 * other hash, such as Poseidon over the scalar field of another curve, use
 * {@link HashAlgorithm.custom}.
 */
export type HashFunction = (elems: Array<bigint>) => bigint;

const CUSTOM_ALGO = -1;
const UINT256_MAX = BigInt('0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF');

export class HashAlgorithm {
  static Poseidon: HashAlgorithm = new HashAlgorithm(0);
  static Keccak256: HashAlgorithm = new HashAlgorithm(1);

  private _algo: number;
  private _hash?: HashFunction;
  private _fieldSize?: bigint;

  constructor(_algo: number) {
    this._algo = _algo;
  }

  /**
   * A hash function supplied by the caller.
   *
   * @param hash - hashes 2 elements (a middle node: left, right) and 3 elements
   * (a leaf: key, value, 1), each below fieldSize, to a value below fieldSize.
   * Entries added with addEntry also hash 4 elements.
   * @param fieldSize - the values of the tree are in the range [0, fieldSize). It
   * must fit in 32 bytes.
   */
  static custom(hash: HashFunction, fieldSize: bigint): HashAlgorithm {
    if (fieldSize <= BigInt(0) || fieldSize > UINT256_MAX + BigInt(1)) {
      throw new Error('The field size must be positive and fit in 32 bytes');
    }
    const algo = new HashAlgorithm(CUSTOM_ALGO);
    algo._hash = hash;
    algo._fieldSize = fieldSize;
    return algo;
  }

  /** The values of the tree are in the range [0, fieldSize) */
  get fieldSize(): bigint {
    switch (this._algo) {
      case 0:
        return FIELD_SIZE;
      case 1:
        // kept as it was: the largest 256-bit value is not accepted
        return UINT256_MAX;
      case CUSTOM_ALGO:
        return this._fieldSize as bigint;
      default:
        throw new Error(`Unsupported hash algorithm ${this._algo}`);
    }
  }

  checkEntryInField(entry: bigint): boolean {
    return entry >= BigInt(0) && entry < this.fieldSize;
  }

  hash(elems: Array<bigint>): Hash {
    switch (this._algo) {
      case 0:
        return Hash.fromBigInt(poseidon.hash(elems));
      case 1:
        return Hash.fromString(
          keccak256(
            new AbiCoder().encode(
              elems.map(() => 'uint256'),
              elems
            )
          )
        );
      case CUSTOM_ALGO: {
        const res = (this._hash as HashFunction)(elems);
        if (!this.checkEntryInField(res)) {
          throw new Error('The hash function returned a value outside the field');
        }
        return Hash.fromBigInt(res);
      }
      default:
        throw new Error(`Unsupported hash algorithm ${this._algo}`);
    }
  }
}

export class Hash implements IHash {
  // little endian
  bytes: Bytes;

  constructor(_bytes?: Bytes) {
    if (_bytes?.length) {
      if (_bytes.length !== HASH_BYTES_LENGTH) {
        throw new Error(`Expected ${HASH_BYTES_LENGTH} bytes, found ${_bytes.length} bytes`);
      }
      this.bytes = _bytes;
    } else {
      this.bytes = new Uint8Array(HASH_BYTES_LENGTH);
    }
  }

  // returns a new copy, in little endian
  get value(): Bytes {
    return this.bytes;
  }

  // bytes should be in big-endian
  set value(bytes: Bytes) {
    if (bytes.length !== HASH_BYTES_LENGTH) {
      throw `Expected 32 bytes, found ${bytes.length} bytes`;
    }
    this.bytes = swapEndianness(bytes);
  }

  string(): string {
    return this.bigInt().toString(10);
  }

  hex(): string {
    return bytes2Hex(this.bytes);
  }

  equals(hash: Hash): boolean {
    return bytesEqual(this.value, hash.value);
  }

  bigInt(): bigint {
    const bytes = swapEndianness(this.value);
    return BigInt(bytes2BinaryString(bytes));
  }

  static fromString(s: string): Hash {
    try {
      const bigIntValue = BigInt(s);
      return Hash.fromBigInt(bigIntValue);
    } catch (e) {
      const deserializedHash = JSON.parse(s);
      const bytes = Uint8Array.from(Object.values(deserializedHash.bytes));
      return new Hash(bytes);
    }
  }
  static fromBigInt(i: bigint): Hash {
    const bytes = bigIntToUINT8Array(i);

    return new Hash(swapEndianness(bytes));
  }

  static fromHex(h: string | undefined): Hash {
    if (!h) {
      return ZERO_HASH;
    }
    return new Hash(Hex.decodeString(h));
  }

  toJSON() {
    return this.string();
  }
}

export const ZERO_HASH = new Hash();

/**
 * @deprecated The method should not be used and will be removed in the next major version,
 * please use Hash.fromBigInt instead
 */
export const newHashFromBigInt = (bigNum: bigint): Hash => {
  return Hash.fromBigInt(bigNum);
};

/**
 * @deprecated The method should not be used and will be removed in the next major version,
 * please use Hash.fromBigInt instead
 */
export const newHashFromHex = (h: string): Hash => {
  return Hash.fromHex(h);
};

/**
 * @deprecated The method should not be used and will be removed in the next major version,
 * please use Hash.fromBigString instead
 */
export const newHashFromString = (decimalString: string): Hash => {
  return Hash.fromString(decimalString);
};

export const hashElems = (e: Array<bigint>, algo: HashAlgorithm): Hash => {
  return algo.hash(e);
};

export const hashElemsKey = (k: bigint, e: Array<bigint>, algo: HashAlgorithm): Hash => {
  return algo.hash([...e, k]);
};

export const circomSiblingsFromSiblings = (siblings: Siblings, levels: number): Siblings => {
  for (let i = siblings.length; i < levels; i += 1) {
    siblings.push(ZERO_HASH);
  }
  return siblings;
};
