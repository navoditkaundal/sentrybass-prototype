const fs = require('fs');
const path = require('path');
const {
  JsonRpcProvider,
  Wallet,
  Contract,
  keccak256,
  toUtf8Bytes,
} = require('ethers');

const ROOT = path.resolve(__dirname, '../..');

const DEPLOYMENT_PATH = path.join(
  ROOT,
  'data/contract/deployment.json'
);

const ABI_PATH = path.join(
  ROOT,
  'data/contract/AuditCheckpointRegistryABI.json'
);

function loadConfiguration() {
  if (!fs.existsSync(DEPLOYMENT_PATH)) {
    throw new Error('Deployment metadata not found.');
  }

  if (!fs.existsSync(ABI_PATH)) {
    throw new Error('Contract ABI not found.');
  }

  const deployment = JSON.parse(
    fs.readFileSync(DEPLOYMENT_PATH, 'utf8')
  );

  const abi = JSON.parse(
    fs.readFileSync(ABI_PATH, 'utf8')
  );

  return { deployment, abi };
}

function createRegistryService(options = {}) {
  const rpcUrl =
    options.rpcUrl ||
    process.env.RPC_URL ||
    'http://127.0.0.1:8545';

  const { deployment, abi } = loadConfiguration();

  const expectedChainId = BigInt(deployment.chainId);

  const provider = new JsonRpcProvider(rpcUrl);

  async function connect() {
    const network = await provider.getNetwork();

    if (network.chainId !== expectedChainId) {
      throw new Error(
        `Wrong blockchain network. Expected chain ID ${expectedChainId}, ` +
        `received ${network.chainId}.`
      );
    }

    // Use a private key supplied through the environment when available.
    // Otherwise, use the first unlocked account on the local development node.
    let signer;

    if (process.env.BLOCKCHAIN_PRIVATE_KEY) {
      signer = new Wallet(
        process.env.BLOCKCHAIN_PRIVATE_KEY,
        provider
      );
    } else {
      signer = await provider.getSigner(0);
    }

    const contract = new Contract(
      deployment.address,
      abi,
      signer
    );

    return { provider, signer, contract };
  }

  function validateCheckpoint(checkpoint) {
    if (
      !checkpoint ||
      !Number.isSafeInteger(checkpoint.sequence) ||
      checkpoint.sequence < 1
    ) {
      throw new Error('Checkpoint sequence must be a positive safe integer.');
    }

    if (
      typeof checkpoint.checkpointHash !== 'string' ||
      !/^[a-fA-F0-9]{64}$/.test(checkpoint.checkpointHash)
    ) {
      throw new Error(
        'Checkpoint hash must be a 64-character SHA-256 hexadecimal string.'
      );
    }
  }

  async function anchorCheckpoint(checkpoint) {
    validateCheckpoint(checkpoint);

    const { contract } = await connect();

    const sequence = BigInt(checkpoint.sequence);
    const checkpointHash = `0x${checkpoint.checkpointHash}`;

    const existing = await contract.getCheckpoint(sequence);

    if (existing.exists) {
      if (
        existing.checkpointHash.toLowerCase() ===
        checkpointHash.toLowerCase()
      ) {
        return {
          anchored: false,
          alreadyAnchored: true,
          sequence: checkpoint.sequence,
          checkpointHash,
        };
      }

      throw new Error(
        `Sequence ${checkpoint.sequence} is already anchored with a different hash.`
      );
    }

    const transaction = await contract.anchorCheckpoint(
      sequence,
      checkpointHash
    );

    const receipt = await transaction.wait();

    return {
      anchored: true,
      alreadyAnchored: false,
      sequence: checkpoint.sequence,
      checkpointHash,
      transactionHash: receipt.hash,
      blockNumber: receipt.blockNumber,
    };
  }

  async function verifyCheckpoint(checkpoint) {
    validateCheckpoint(checkpoint);

    const { contract } = await connect();

    const onChain = await contract.getCheckpoint(
      BigInt(checkpoint.sequence)
    );

    const expectedHash = `0x${checkpoint.checkpointHash}`;

    return {
      sequence: checkpoint.sequence,
      exists: onChain.exists,
      matches:
        onChain.exists &&
        onChain.checkpointHash.toLowerCase() ===
          expectedHash.toLowerCase(),
      onChainHash: onChain.exists
        ? onChain.checkpointHash
        : null,
      localHash: expectedHash,
    };
  }

  async function getCheckpoint(sequence) {
    if (!Number.isSafeInteger(sequence) || sequence < 1) {
      throw new Error('Sequence must be a positive safe integer.');
    }

    const { contract } = await connect();

    const result = await contract.getCheckpoint(BigInt(sequence));

    return {
      sequence,
      exists: result.exists,
      checkpointHash: result.exists
        ? result.checkpointHash
        : null,
      anchoredAt: result.exists
        ? Number(result.anchoredAt)
        : null,
    };
  }

  return {
    anchorCheckpoint,
    verifyCheckpoint,
    getCheckpoint,
  };
}

module.exports = { createRegistryService };
