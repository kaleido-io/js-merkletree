import { InMemoryDB, LocalStorageDB, IndexedDBStorage } from '../src/lib/db';
import { str2Bytes } from '../src/lib/utils';
import { HashAlgorithm } from '../src/lib/hash/hash';
import { Merkletree, verifyProof } from '../src/lib/merkletree';
import { FIELD_SIZE } from '../src/constants';
// eslint-disable-next-line @typescript-eslint/ban-ts-comment
// @ts-ignore: the package has no type declarations
import { poseidonBls12381 } from 'circomlibjs';

import 'mock-local-storage';
import 'fake-indexeddb/auto';

// A tree with a hash function that the library does not have: Poseidon over
// the scalar field of BLS12-381, from the kaleido-io fork of circomlibjs.
const R = BigInt('52435875175126190479447740508185965837690552500527637822603658699938581184513');
const algo = HashAlgorithm.custom((elems) => poseidonBls12381.poseidon(elems), R);

const storages = {
  memoryStorage: (prefix: string) => new InMemoryDB(str2Bytes(prefix), algo),
  localStorage: (prefix: string) => new LocalStorageDB(str2Bytes(prefix), algo),
  indexedDB: (prefix: string) => new IndexedDBStorage(str2Bytes(prefix), algo)
};

// a key that takes 255 bits: not an element of the scalar field of BN254
const bigKey = (BigInt(1) << BigInt(254)) + BigInt(5);

for (const [name, newStorage] of Object.entries(storages)) {
  describe(`tree with a custom hash algorithm: ${name}`, () => {
    const newTree = async (prefix: string) => {
      const mt = new Merkletree(newStorage(prefix), true, 64);
      await mt.add(BigInt(7), BigInt(77));
      await mt.add(BigInt(8), BigInt(88));
      await mt.add(BigInt(32), BigInt(3232));
      await mt.add(bigKey, BigInt(55));
      return mt;
    };

    // The circom verifier (SMTVerifierGeneric of the kaleido-io fork of
    // circomlib) and the Go and Solidity implementations of the same tree are
    // tested with these values
    it('gives the root and the proofs of the other implementations', async () => {
      const mt = await newTree(`${name}-root`);
      const root = await mt.root();
      expect(root.string()).toEqual(
        '2971781099859936032537688189846686075608065490646255167671340852313129983783'
      );

      // 9 is not in the tree: its path ends at the leaf of the 255-bit key
      const cp = await mt.generateCircomVerifierProof(BigInt(9), root);
      expect(cp.fnc).toEqual(1);
      expect(cp.isOld0).toEqual(false);
      expect(cp.oldKey.bigInt()).toEqual(bigKey);
      expect(cp.oldValue.bigInt()).toEqual(BigInt(55));
      expect(cp.siblings.length).toEqual(64);
      expect(cp.siblings[0].string()).toEqual(
        '6078233907940003030593380544987085887133951777386350432180561269130290290766'
      );
      expect(cp.siblings[1].string()).toEqual(
        '31501430224685219936706133600334306223781567383635316873588849817232830676635'
      );
      expect(cp.siblings[2].bigInt()).toEqual(BigInt(0));

      const inclusion = await mt.generateCircomVerifierProof(bigKey, root);
      expect(inclusion.fnc).toEqual(0);
      expect(inclusion.value.bigInt()).toEqual(BigInt(55));
    });

    it('verifies its proofs', async () => {
      const mt = await newTree(`${name}-verify`);
      const root = await mt.root();
      const { proof, value } = await mt.generateProof(bigKey, root);
      expect(proof.existence).toEqual(true);
      expect(await verifyProof(root, proof, bigKey, value, algo)).toEqual(true);
      expect(await verifyProof(root, proof, bigKey, value + BigInt(1), algo)).toEqual(false);
    });

    it('takes the values of its field, and no others', async () => {
      const mt = await newTree(`${name}-field`);
      // above the scalar field of BN254, in that of BLS12-381
      expect(R - BigInt(1) > FIELD_SIZE).toEqual(true);
      await mt.add(R - BigInt(1), R - BigInt(2));
      await mt.update(R - BigInt(1), R - BigInt(1));
      const { proof, value } = await mt.generateProof(R - BigInt(1));
      expect(proof.existence).toEqual(true);
      expect(value).toEqual(R - BigInt(1));

      await expect(mt.add(R, BigInt(1))).rejects.toEqual('key not inside the finite field');
      await expect(mt.add(BigInt(1), R)).rejects.toEqual('value not inside the finite field');
      await expect(mt.add(BigInt(-1), BigInt(1))).rejects.toEqual(
        'key not inside the finite field'
      );
      await expect(mt.update(bigKey, R)).rejects.toEqual('key not inside the finite field');
    });

    it('updates and deletes', async () => {
      const mt = await newTree(`${name}-update`);
      const before = await mt.root();
      await mt.update(bigKey, BigInt(56));
      expect((await mt.get(bigKey)).value).toEqual(BigInt(56));
      await mt.update(bigKey, BigInt(55));
      expect((await mt.root()).bigInt()).toEqual(before.bigInt());

      await mt.delete(bigKey);
      const { proof } = await mt.generateProof(bigKey);
      expect(proof.existence).toEqual(false);
      await mt.add(bigKey, BigInt(55));
      expect((await mt.root()).bigInt()).toEqual(before.bigInt());
    });
  });
}

describe('HashAlgorithm.custom', () => {
  it('requires a field that fits in 32 bytes', () => {
    const hash = () => BigInt(0);
    expect(() => HashAlgorithm.custom(hash, BigInt(0))).toThrow();
    expect(() => HashAlgorithm.custom(hash, (BigInt(1) << BigInt(256)) + BigInt(1))).toThrow();
    expect(HashAlgorithm.custom(hash, BigInt(1) << BigInt(256)).fieldSize).toEqual(
      BigInt(1) << BigInt(256)
    );
  });

  it('rejects a hash outside the field', () => {
    const outside = HashAlgorithm.custom(() => BigInt(100), BigInt(100));
    expect(() => outside.hash([BigInt(1), BigInt(2)])).toThrow(
      'The hash function returned a value outside the field'
    );
    const inside = HashAlgorithm.custom(() => BigInt(99), BigInt(100));
    expect(inside.hash([BigInt(1), BigInt(2)]).bigInt()).toEqual(BigInt(99));
  });

  it('leaves the built-in algorithms as they were', () => {
    expect(HashAlgorithm.Poseidon.fieldSize).toEqual(FIELD_SIZE);
    expect(HashAlgorithm.Poseidon.checkEntryInField(FIELD_SIZE - BigInt(1))).toEqual(true);
    expect(HashAlgorithm.Poseidon.checkEntryInField(FIELD_SIZE)).toEqual(false);
    const max = (BigInt(1) << BigInt(256)) - BigInt(1);
    expect(HashAlgorithm.Keccak256.checkEntryInField(max - BigInt(1))).toEqual(true);
    expect(HashAlgorithm.Keccak256.checkEntryInField(max)).toEqual(false);
  });
});
