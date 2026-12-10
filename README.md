# js-merkletree

A browsers compatible TypeScript implementation of a Merkle Tree data structure for efficient and secure data verification and storage. This library is developed and maintained by the Iden3 team

## Installation

```bash
npm install @iden3/js-merkletree
```

For more detailed usage and examples, please refer to the documentation and tests.

## Hash algorithms

The storage of a tree is created with the hash algorithm of the tree. `HashAlgorithm.Poseidon` (over the scalar field of BN254, the default) and `HashAlgorithm.Keccak256` are built in. For any other hash, such as Poseidon over the scalar field of another curve, give the function and the size of its field:

```ts
import { HashAlgorithm, InMemoryDB, Merkletree, str2Bytes } from '@iden3/js-merkletree';

// hash: (elems: bigint[]) => bigint, for 2 elements (left, right) and 3 (key, value, 1)
const algo = HashAlgorithm.custom(hash, fieldSize);
const tree = new Merkletree(new InMemoryDB(str2Bytes('prefix'), algo), true, 64);
```

The keys, values and hashes of the tree are then in the range `[0, fieldSize)`, which must fit in 32 bytes. Pass the same algorithm to `verifyProof`.

## Contributing

We welcome contributions to the js-merkletree library.

## License

js-merkletree is part of the iden3 project copyright 2024 0kims association

This project is licensed under either of

- [Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0) ([`LICENSE-APACHE`](LICENSE-APACHE))
- [MIT license](https://opensource.org/licenses/MIT) ([`LICENSE-MIT`](LICENSE-MIT))

at your option.

## Acknowledgments

This library is developed and maintained by the Iden3 team as part of their effort to build a decentralized, privacy-preserving identity management system. Special thanks to all the contributors and the open-source community for their support.
