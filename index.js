const express = require('express')
const app = express()
const port = 3000

const SHA256 = require("crypto-js/sha256");

const EC = require('elliptic').ec;
const ec = new EC('secp256k1');

class Txn {
    constructor({ from, to, amount }) {
        this.from = from;
        this.to = to;
        this.amount = amount;
    }

    calculateHash() {
        return SHA256(this.from + this.to + this.amount).toString()
    }

    signTxn(signingKey) {
        if (signingKey.getPublic("hex") !== this.from) {
            throw new Error("You cannot sign transactions for other wallets!")
        }
        const hashTxn = this.calculateHash();
        const sig = signingKey.sign(hashTxn, "base64");
        this.signature = sig.toDER("hex");
    }

    isValid() {
        if (this.from === "coinbase") return true;

        if (!this.signature || this.signature.length === 0) {
            throw new Error("No signature in this transaction")
        }

        const publicKey = ec.keyFromPublic(this.from, "hex");
        return publicKey.verify(this.calculateHash(), this.signature);
    }
}

class Block {
    constructor({ index, txns, previousHash }) {
        this.index = index;
        this.txns = txns.map(t => new Txn(t));
        this.previousHash = previousHash;
        this.nonce = 0;
        this.hash = this.calculateHash();
    }

    calculateHash() {
        return SHA256(
            this.index + this.previousHash + JSON.stringify(this.txns) + this.nonce
        ).toString()
    }

    hasValidTxns() {
        for (const txn of this.txns) {
            if (!txn.isValid()) {
                return false;
            }
        }

        return true;
    }
}

class BlockChain {
    constructor() {
        this.chain = [this.createGenesisBlock()]
        this.balances = new Map();
        this.difficulty = 3;
        this.pendingTransactions = [];
        setInterval(() => this.minePendingTransactions(), 5000);
    }

    createGenesisBlock() {
        return new Block({
            index: 0, previousHash: 0, txns: [{ from: "genesis", to: "genesis", amount: 0 }]
        })
    }

    getLatestBlock() {
        return this.chain[this.chain.length - 1];
    }

    addNewTxn(txn) {

        if(!txn.from || !txn.to || !txn.amount) {
            throw new Error("Transaction must include from, to, and amount fields");
        }

        if(!txn.isValid()) {
            throw new Error("Cannot add invalid transaction to chain");
        }

        this.pendingTransactions.push(txn);
    }

    minePendingTransactions(minerAddress = "miner1") {
        if (this.pendingTransactions.length === 0) return;

        // Add miner reward
        this.pendingTransactions.push({ from: "coinbase", to: minerAddress, amount: 1 });

        const newBlock = new Block({
            txns: this.pendingTransactions, previousHash: this.getLatestBlock().hash, index: this.chain.length
        });

        this.mineBlock(newBlock);
        this.chain.push(newBlock);

        // Update balances
        for (const txn of this.pendingTransactions) {
            if (!txn.to || !txn.from || !txn.amount) continue;

            const { to, from, amount } = txn;
            if (typeof amount !== "number" || amount <= 0) continue;

            const fromBalance = this.balances.get(from);
            const toBalance = this.balances.get(to);
            const newFromBalance = typeof fromBalance === "number" ? fromBalance - amount : -amount;
            const newToBalance = typeof toBalance === "number" ? toBalance + amount : amount;

            this.balances.set(from, newFromBalance);
            this.balances.set(to, newToBalance);
        }

        this.pendingTransactions = [];
    }

    mineBlock(block) {
        while (block.hash.substring(0, this.difficulty) !== Array(this.difficulty + 1).join("0")) {
            block.nonce++;
            block.hash = block.calculateHash();
        }
    }

    isValid() {
        for (let i = 1; i < this.chain.length; i++) {
            const currentBlock = this.chain[i];
            const previousBlock = this.chain[i - 1];

            if(!currentBlock.hasValidTxns()) {
                return false;
            }

            if (currentBlock.hash !== currentBlock.calculateHash()) {
                return false;
            }

            if (currentBlock.previousHash !== previousBlock.hash) {
                return false;
            }
        }

        return true;
    }

    toString() {
        return (`${JSON.stringify(this.chain, "", "\t")}/n/n${Array.from(this.balances.entries()).map(([key, value]) => `${key} ${value}`)}`)
    }
}

const blockChain = new BlockChain();



blockChain.addNewTxn({
    from: "jamal",
    to: "karri",
    amount: 1
})
blockChain.addNewTxn({
    from: "karri",
    to: "jamal",
    amount: 2
})


app.get('/', (req, res) => {
    res.send(blockChain.toString())
})

app.listen(port, () => {
    console.log(`Example app listening on port ${port}`)
})
