import 'dotenv/config';
import sqlite from '@prisma/orm-sqlite/runtime';
import { contractFromJson } from '@prisma/orm-sqlite/static';
import contractJson from './contract.json' with { type: 'json' };

export const contract = contractFromJson(contractJson);
export const db = sqlite({
    contract,
    path: './dev.db',
});