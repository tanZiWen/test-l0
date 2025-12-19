use zkp::{Digest, Proof, Scalar, Scalars, Vk};
use serde::{Deserialize, Serialize};
use generic_array::GenericArray;
use generic_array::typenum::U8;
use generic_array::typenum::U16;
use generic_array::typenum::Unsigned;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Debug, Clone)]
pub struct Tx<S: Scalar, D: Digest<S>> {
    pub inputs: Vec<In<D>>,
    pub outputs: Vec<Out<S, D>>,
}

#[derive(Debug, Clone)]
pub struct Out<S: Scalar, D: Digest<S>> {
    pub amount: S,
    pub to: D,
    pub data: Vec<S>,
}
#[derive(Debug, Clone)]
pub struct In<D> {
    pub prev_out: D,
}

#[derive(Debug, Clone)]
pub struct Wt<const N:  usize, S: Scalar, D: Digest<S>, P: Proof<S>, V:  Vk<N, S, P>> {
    pub witnesses:  Vec<Witness<N, S, P, V>>,
    pub val: Tx<S, D>,
}

#[derive(Debug, Clone)]
pub enum Witness<const N: usize, S: Scalar, P:  Proof<S>, V:  Vk<N, S, P>> {
    Sig(SigWitness<S>),
    Proof(ProofWitness<N, P, V>),
}

#[derive(Debug, Clone)]
pub struct SigWitness<S: Scalar> {
    pub pk: PublicKey<S>,
    pub sig: Signature<S>,
}

#[derive(Debug, Clone)]
pub struct ProofWitness<const N: usize, P, V> {
    pub vk: V,
    pub proof: P,
}

impl<S: Scalar, D: Digest<S>> Tx<S, D> {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        
        bytes.extend((self.inputs.len() as u32).to_le_bytes());
        for input in &self.inputs {
            bytes.extend(input.encode());
        }
        
        bytes.extend((self.outputs.len() as u32).to_le_bytes());
        for output in &self.outputs {
            bytes.extend(output.encode());
        }
        
        bytes
    }
    
    pub fn decode(data: &[u8]) -> anyhow::Result<Self> {
        let mut offset = 0;
        
        let inputs_len = u32::from_le_bytes(data[offset..offset+4].try_into()?) as usize;
        offset += 4;
        
        let mut inputs = Vec::new();
        for _ in 0..inputs_len {
            let input = In::<D>::decode(&data[offset..])?;
            let input_size = input.encoded_size();
            inputs.push(input);
            offset += input_size;
        }
        
        let outputs_len = u32::from_le_bytes(data[offset..offset+4].try_into()?) as usize;
        offset += 4;
        
        let mut outputs = Vec::new();
        for _ in 0..outputs_len {
            let output = Out::<S, D>::decode(&data[offset..])?;
            let output_size = output.encoded_size();
            outputs.push(output);
            offset += output_size;
        }
        
        Ok(Tx { inputs, outputs })
    }
}

impl<S: Scalar, D: Digest<S>> Out<S, D> {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        
        bytes.extend(self.amount.to_bytes());
        
        let to_scalars = self.to.to_scalars();
        for scalar in to_scalars {
            bytes.extend(scalar.to_bytes());
        }
        
        bytes.extend((self.data.len() as u32).to_le_bytes());
        for scalar in &self.data {
            bytes.extend(scalar.to_bytes());
        }
        
        bytes
    }
    
    pub fn decode(data: &[u8]) -> anyhow::Result<Self> {
        let mut offset = 0;
        
        let amount_bytes = &data[offset..offset + S::BYTELEN::to_usize()];
        let amount = S::from_bytes(GenericArray::from_slice(amount_bytes).clone());
        offset += S::BYTELEN::to_usize();
        
        let digest_len = D::LEN::to_usize() * S::BYTELEN::to_usize();
        let digest_bytes = &data[offset..offset + digest_len];
        let mut scalars = Vec::new();
        for chunk in digest_bytes.chunks(S::BYTELEN::to_usize()) {
            scalars.push(S::from_bytes(GenericArray::from_slice(chunk).clone()));
        }
        let to = D::from_scalars(GenericArray::try_from_iter(scalars)?);
        offset += digest_len;
        
        let data_len = u32::from_le_bytes(data[offset..offset+4].try_into()?) as usize;
        offset += 4;
        
        let mut data_scalars = Vec::new();
        for _ in 0..data_len {
            let scalar_bytes = &data[offset..offset + S::BYTELEN::to_usize()];
            data_scalars.push(S::from_bytes(GenericArray::from_slice(scalar_bytes).clone()));
            offset += S::BYTELEN::to_usize();
        }
        
        Ok(Out { amount, to, data: data_scalars })
    }
    
    pub fn encoded_size(&self) -> usize {
        S::BYTELEN::to_usize() + 
        D::LEN::to_usize() * S::BYTELEN::to_usize() + 
        4 + 
        self.data.len() * S::BYTELEN::to_usize()
    }
}

impl<D: Clone> In<D> {
    pub fn encode<S: Scalar>(&self) -> Vec<u8> 
    where 
        D: Digest<S>
    {
        self.prev_out
            .clone()
            .to_scalars()
            .into_iter()
            .flat_map(|s| s.to_bytes())
            .collect()
    }
    
    pub fn decode<S: Scalar>(data: &[u8]) -> anyhow::Result<Self> 
    where 
        D: Digest<S>
    {
        let mut scalars = Vec::new();
        for chunk in data.chunks(S::BYTELEN::to_usize()) {
            if chunk.len() == S::BYTELEN::to_usize() {
                scalars.push(S::from_bytes(GenericArray::from_slice(chunk).clone()));
            }
        }
        let prev_out = D::from_scalars(GenericArray::try_from_iter(scalars.into_iter().take(D::LEN::to_usize()))?);
        Ok(In { prev_out })
    }
    
    pub fn encoded_size<S: Scalar>(&self) -> usize 
    where 
        D: Digest<S>
    {
        D::LEN::to_usize() * S::BYTELEN::to_usize()
    }
}

impl<const N: usize, S: Scalar, D: Digest<S>, P: Proof<S>, V: Vk<N, S, P>> Wt<N, S, D, P, V> {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        
        bytes.extend((self.witnesses.len() as u32).to_le_bytes());
        for witness in &self.witnesses {
            bytes.extend(witness.encode());
        }
        
        bytes.extend(self.val.encode());
        
        bytes
    }
    
    pub fn decode(data: &[u8]) -> anyhow::Result<Self> {
        let mut offset = 0;
        
        let witnesses_len = u32::from_le_bytes(data[offset..offset+4].try_into()?) as usize;
        offset += 4;
        
        let mut witnesses = Vec::new();
        for _ in 0..witnesses_len {
            let witness = Witness::<N, S, P, V>::decode(&data[offset..])?;
            let witness_size = witness.encoded_size();
            witnesses.push(witness);
            offset += witness_size;
        }
        
        let val = Tx::<S, D>::decode(&data[offset..])?;
        
        Ok(Wt { witnesses, val })
    }
}

impl<const N: usize, S: Scalar, P: Proof<S>, V: Vk<N, S, P>> Witness<N, S, P, V> {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        match self {
            Witness::Sig(sig) => {
                bytes.push(0);
                bytes.extend(sig.encode());
            }
            Witness::Proof(proof) => {
                bytes.push(1);
                bytes.extend(proof.encode());
            }
        }
        bytes
    }
    
    pub fn decode(data: &[u8]) -> anyhow::Result<Self> {
        match data[0] {
            0 => Ok(Witness::Sig(SigWitness::<S>::decode(&data[1..])?)),
            1 => Ok(Witness::Proof(ProofWitness::<N, P, V>::decode(&data[1..])?)),
            _ => anyhow::bail!("Invalid witness type"),
        }
    }
    
    pub fn encoded_size(&self) -> usize {
        1 + match self {
            Witness::Sig(sig) => sig.encoded_size(),
            Witness::Proof(proof) => proof.encoded_size(),
        }
    }
}

impl<S: Scalar> SigWitness<S> {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend(self.pk.encode());
        bytes.extend(self.sig.encode());
        bytes
    }
    
    pub fn decode(data: &[u8]) -> anyhow::Result<Self> {
        let pk_size = 8 * S::BYTELEN::to_usize();
        let pk = PublicKey::<S>::decode(&data[..pk_size])?;
        let sig = Signature::<S>::decode(&data[pk_size..])?;
        Ok(SigWitness { pk, sig })
    }
    
    pub fn encoded_size(&self) -> usize {
        self.pk.encoded_size() + self.sig.encoded_size()
    }
}

impl<const N: usize, P, V> ProofWitness<N, P, V>
where
    P: Clone,
    V: Clone,
{
    pub fn encode<S: Scalar>(&self) -> Vec<u8>
    where
        P: Scalars<S>,
        V: Scalars<S>,
    {
        let mut bytes = Vec::new();
        
        let vk_scalars = self.vk.clone().to_scalars();
        for scalar in vk_scalars {
            bytes.extend(scalar.to_bytes());
        }
        
        let proof_scalars = self.proof.clone().to_scalars();
        for scalar in proof_scalars {
            bytes.extend(scalar.to_bytes());
        }
        
        bytes
    }
    
    pub fn decode<S: Scalar>(data: &[u8]) -> anyhow::Result<Self>
    where
        P: Scalars<S>,
        V: Scalars<S>,
    {
        let vk_len = V::LEN::to_usize() * S::BYTELEN::to_usize();
        let vk_bytes = &data[..vk_len];
        let mut vk_scalars = Vec::new();
        for chunk in vk_bytes.chunks(S::BYTELEN::to_usize()) {
            vk_scalars.push(S::from_bytes(GenericArray::from_slice(chunk).clone()));
        }
        let vk = V::from_scalars(GenericArray::try_from_iter(vk_scalars)?);
        
        let proof_bytes = &data[vk_len..];
        let mut proof_scalars = Vec::new();
        for chunk in proof_bytes.chunks(S::BYTELEN::to_usize()) {
            if chunk.len() == S::BYTELEN::to_usize() {
                proof_scalars.push(S::from_bytes(GenericArray::from_slice(chunk).clone()));
            }
        }
        let proof = P::from_scalars(GenericArray::try_from_iter(proof_scalars.into_iter().take(P::LEN::to_usize()))?);
        
        Ok(ProofWitness { vk, proof })
    }
    
    pub fn encoded_size<S: Scalar>(&self) -> usize
    where
        P: Scalars<S>,
        V: Scalars<S>,
    {
        (V::LEN::to_usize() + P::LEN::to_usize()) * S::BYTELEN::to_usize()
    }
}

impl<S: Scalar> SigWitness<S> {
    pub fn new(pk_data: [S; 8], sig_data: [S; 16]) -> Self {
        Self {
            pk: PublicKey(GenericArray::from(pk_data)),
            sig: Signature(GenericArray::from(sig_data)),
        }
    }
    
    pub fn from_hex_strings(pk_hex: &str, sig_hex: &str) -> Result<Self> {
        Ok(Self {
            pk: PublicKey::<S>::from_0x(pk_hex.as_bytes())?,  
            sig: Signature::<S>::from_0x(sig_hex.as_bytes())?,
        })
    }
    
    pub fn to_hex_strings(&self) -> (String, String) {
        (self.pk.clone().to_0x(), self.sig.clone().to_0x())
    }
}

#[derive(Debug, Clone)]
pub struct PublicKey<S>(GenericArray<S, U8>);
#[derive(Debug, Clone)]
pub struct Signature<S>(GenericArray<S, U16>);

impl<S: Scalar> Scalars<S> for PublicKey<S> {
    type LEN = U8;
    
    fn to_scalars(self) -> GenericArray<S, Self::LEN> {
        self.0
    }
    
    fn from_scalars(scalars: impl Into<GenericArray<S, Self::LEN>>) -> Self {
        Self(scalars.into())
    }
}

impl<S: Scalar> Scalars<S> for Signature<S> {
    type LEN = U16;
    
    fn to_scalars(self) -> GenericArray<S, Self::LEN> {
        self.0
    }
    
    fn from_scalars(scalars: impl Into<GenericArray<S, Self::LEN>>) -> Self {
        Self(scalars.into())
    }
}

impl<S: Scalar> PublicKey<S> {
    pub fn encode(&self) -> Vec<u8> {
        self.0.iter().flat_map(|s| s.to_bytes()).collect()
    }
    
    pub fn decode(data: &[u8]) -> anyhow::Result<Self> {
        let mut scalars = Vec::new();
        for chunk in data.chunks(S::BYTELEN::to_usize()) {
            if chunk.len() == S::BYTELEN::to_usize() {
                scalars.push(S::from_bytes(GenericArray::from_slice(chunk).clone()));
            }
        }
        Ok(Self(GenericArray::try_from_iter(scalars.into_iter().take(8))?))
    }
    
    pub fn encoded_size(&self) -> usize {
        8 * S::BYTELEN::to_usize()
    }
}

impl<S: Scalar> Signature<S> {
    pub fn encode(&self) -> Vec<u8> {
        self.0.iter().flat_map(|s| s.to_bytes()).collect()
    }
    
    pub fn decode(data: &[u8]) -> anyhow::Result<Self> {
        let mut scalars = Vec::new();
        for chunk in data.chunks(S::BYTELEN::to_usize()) {
            if chunk.len() == S::BYTELEN::to_usize() {
                scalars.push(S::from_bytes(GenericArray::from_slice(chunk).clone()));
            }
        }
        Ok(Self(GenericArray::try_from_iter(scalars.into_iter().take(16))?))
    }
    
    pub fn encoded_size(&self) -> usize {
        16 * S::BYTELEN::to_usize()
    }
}


pub fn main() {
    // This is a placeholder main function.
    // The actual logic will depend on how you want to use the Tx, Out, In, Wt, and Witness structs.
    println!("Transaction module initialized.");
}
