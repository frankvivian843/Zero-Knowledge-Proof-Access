# 🔐 Zero-Knowledge Proof Access System

A Clarity smart contract that demonstrates Zero-Knowledge (ZK) privacy mechanisms for educational purposes. This contract implements a basic ZK proof system where users can prove they have access rights without revealing their secret credentials.

## 🎯 What You'll Learn

- 🧩 **Zero-Knowledge Proofs**: How to verify knowledge without revealing the secret
- 🔒 **Privacy-Preserving Authentication**: Access control without exposing credentials  
- 🎲 **Challenge-Response Protocols**: Interactive proof systems
- 📊 **Commitment Schemes**: Binding users to their secrets without disclosure
- 🛡️ **Access Control**: Role-based permissions using ZK mechanisms

## 🚀 Quick Start

### Prerequisites

- [Clarinet](https://github.com/hirosystems/clarinet) installed
- Basic understanding of Clarity smart contracts

### Installation

```bash
git clone <your-repo>
cd zero-knowledge-proof-access
clarinet console
```

## 📋 How It Works

### 1. 🔑 User Registration
Users register by providing a commitment hash of their secret:

```clarity
(contract-call? .zero-knowledge-proof-access register-user 
  0x1234567890abcdef1234567890abcdef12345678 
  u5)
```

### 2. 🎯 Challenge Generation
System generates challenges for proof verification:

```clarity
(contract-call? .zero-knowledge-proof-access generate-challenge u12345)
```

### 3. 📝 Proof Submission
Users submit proofs without revealing their secret:

```clarity
(contract-call? .zero-knowledge-proof-access submit-proof 
  u98765 
  u1000500)
```

### 4. 🚪 Resource Access
Access resources using valid proofs:

```clarity
(contract-call? .zero-knowledge-proof-access request-access 
  u1 
  u1)
```

## 🎮 Usage Examples

### Register a New User
```clarity
(contract-call? .zero-knowledge-proof-access register-user 
  (keccak256 "my-secret-123") 
  u3)
```

### Create a Protected Resource
```clarity
(contract-call? .zero-knowledge-proof-access create-resource 
  "Secret Documents" 
  u3)
```

### Submit Zero-Knowledge Proof
```clarity
(contract-call? .zero-knowledge-proof-access submit-proof 
  u123456 
  u1000789)
```

### Check User Registration Status
```clarity
(contract-call? .zero-knowledge-proof-access is-user-registered 
  'SP1HTBVD3JG9C05J7HBJTHGR0GGW7KX975MG9)
```

### View Contract Statistics
```clarity
(contract-call? .zero-knowledge-proof-access get-contract-stats)
```

## 🏗️ Contract Architecture

### 📊 Core Data Structures

- **user-commitments**: Store user commitment hashes and access levels
- **access-proofs**: Track submitted proofs and verification status  
- **resource-access**: Define protected resources and requirements
- **user-sessions**: Manage active access sessions

### 🔧 Key Functions

| Function | Description | Privacy Level |
|----------|-------------|---------------|
| `register-user` | Register with commitment hash | 🟢 Private |
| `submit-proof` | Submit ZK proof for verification | 🟢 Private |
| `request-access` | Access resource with valid proof | 🟡 Semi-Private |
| `generate-challenge` | Get challenge for proof | 🔵 Public |

## 🛡️ Security Features

- ✅ **Zero-Knowledge**: Secrets never revealed during verification
- ✅ **Time-Limited Proofs**: Prevents replay attacks
- ✅ **Role-Based Access**: Different access levels for resources
- ✅ **Session Management**: Secure session handling
- ✅ **Challenge Randomization**: Prevents predictable challenges

## 🧪 Testing

Run the test suite:

```bash
clarinet test
```

Test specific scenarios:

```bash
clarinet console
# Test user registration
(contract-call? .zero-knowledge-proof-access register-user 0x123... u1)

# Test proof submission  
(contract-call? .zero-knowledge-proof-access submit-proof u999 u1000123)

# Test access request
(contract-call? .zero-knowledge-proof-access request-access u1 u1)
```

## 📚 Educational Concepts

### 🧠 Zero-Knowledge Fundamentals

1. **Completeness**: Valid proofs always verify
2. **Soundness**: Invalid proofs never verify  
3. **Zero-Knowledge**: No information leaked beyond validity

### 🔄 Proof Protocol

```
User                    Contract
 |                         |
 |-- Register(hash(s)) --> |  (Commitment Phase)
 |                         |
 |<-- Challenge(c) ------- |  (Challenge Phase)  
 |                         |
 |-- Proof(s+c) ---------> |  (Response Phase)
 |                         |
 |<-- Verified/Denied ---- |  (Verification Phase)
```

### 🎲 Challenge-Response Flow

1. User commits to secret `s` with `hash(s)`
2. System provides random challenge `c`  
3. User responds with `r = s + c`
4. System verifies without learning `s`

## 🚧 Limitations & Educational Notes

⚠️ **This is an educational implementation**:

- Real ZK systems use more sophisticated cryptography
- Production systems need formal security proofs
- This demo simplifies complexity for learning purposes
- Commitment schemes could be strengthened

## 🤝 Contributing

1. Fork the repository
2. Create your feature branch
3. Add tests for new functionality  
4. Submit a pull request

## 📄 License

MIT License - Feel free to use for educational purposes!

## 🔗 Additional Resources

- [Zero-Knowledge Proofs Explained](https://blog.cryptographyengineering.com/2014/11/27/zero-knowledge-proofs-illustrated-primer/)
- [Clarity Language Reference](https://docs.stacks.co/clarity)
- [Clarinet Documentation](https://github.com/hirosystems/clarinet)

---

🎓 **Happy Learning!** This contract demonstrates core ZK concepts in a practical, educational way. Experiment with different parameters and explore how zero-knowledge proofs protect privacy while enabling verification.
