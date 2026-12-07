'use strict';

const fs = require('node:fs');
const path = require('node:path');
const solc = require('solc');

const projectRoot = path.resolve(__dirname, '..');

const contractPath = path.join(
  projectRoot,
  'contracts',
  'AuditCheckpointRegistry.sol'
);

const source = fs.readFileSync(contractPath, 'utf8');

const input = {
  language: 'Solidity',
  sources: {
    'AuditCheckpointRegistry.sol': {
      content: source,
    },
  },
  settings: {
    optimizer: {
      enabled: true,
      runs: 200,
    },
    outputSelection: {
      '*': {
        '*': ['abi', 'evm.bytecode.object'],
      },
    },
  },
};

const output = JSON.parse(
  solc.compile(JSON.stringify(input))
);

const diagnostics = output.errors || [];

for (const diagnostic of diagnostics) {
  console.log(diagnostic.formattedMessage);
}

if (diagnostics.some((item) => item.severity === 'error')) {
  process.exit(1);
}

const contract =
  output.contracts['AuditCheckpointRegistry.sol']
    .AuditCheckpointRegistry;

const outputDirectory = path.join(projectRoot, 'data', 'contract');

fs.mkdirSync(outputDirectory, { recursive: true });

fs.writeFileSync(
  path.join(outputDirectory, 'AuditCheckpointRegistryABI.json'),
  JSON.stringify(contract.abi, null, 2)
);

fs.writeFileSync(
  path.join(outputDirectory, 'AuditCheckpointRegistryBytecode.txt'),
  contract.evm.bytecode.object
);

console.log('Contract compiled successfully.');
console.log('ABI and bytecode saved to data/contract/.');
