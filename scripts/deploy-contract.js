'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { ethers } = require('ethers');

async function main() {
  const root = path.resolve(__dirname, '..');

  const rpcUrl =
    process.env.RPC_URL || 'http://127.0.0.1:8545';

  const provider = new ethers.JsonRpcProvider(rpcUrl);
  const network = await provider.getNetwork();

  console.log('Connected to chain ID:', network.chainId.toString());

  const signer = await provider.getSigner(0);

  console.log('Deploying from:', await signer.getAddress());

  const contractDirectory = path.join(root, 'data', 'contract');

  const abi = JSON.parse(
    fs.readFileSync(
      path.join(
        contractDirectory,
        'AuditCheckpointRegistryABI.json'
      ),
      'utf8'
    )
  );

  const bytecode =
    '0x' +
    fs.readFileSync(
      path.join(
        contractDirectory,
        'AuditCheckpointRegistryBytecode.txt'
      ),
      'utf8'
    ).trim();

  const factory = new ethers.ContractFactory(
    abi,
    bytecode,
    signer
  );

  const contract = await factory.deploy();
  await contract.waitForDeployment();

  const address = await contract.getAddress();

  fs.writeFileSync(
    path.join(contractDirectory, 'deployed_address.txt'),
    `${address}\n`
  );

  fs.writeFileSync(
    path.join(contractDirectory, 'deployment.json'),
    JSON.stringify({
      address,
      chainId: network.chainId.toString(),
      deployer: await signer.getAddress(),
      deployedAt: new Date().toISOString(),
    }, null, 2) + '\n'
  );

  console.log('Contract deployed successfully.');
  console.log('Contract address:', address);
}

main().catch((error) => {
  console.error('Deployment failed:', error.shortMessage || error.message);
  process.exitCode = 1;
});
