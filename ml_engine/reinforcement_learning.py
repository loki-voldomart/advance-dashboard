import numpy as np
import tensorflow as tf
from tensorflow import keras
from collections import deque
import random
import pickle
import os
import json

class CyberSecurityEnvironment:
    """RL Environment for cybersecurity defense scenarios"""
    
    def __init__(self, attack_type='dos'):
        self.attack_type = attack_type
        self.state_size = 20  # Network features
        self.action_size = 5  # Defense actions
        self.current_state = None
        self.attack_intensity = 0.0
        self.defense_effectiveness = 0.0
        self.episode_step = 0
        self.max_episode_steps = 100
        
        # Define action space
        self.actions = {
            0: 'monitor',      # Continue monitoring
            1: 'rate_limit',   # Apply rate limiting
            2: 'block_ip',     # Block source IP
            3: 'quarantine',   # Quarantine affected systems
            4: 'escalate'      # Escalate to human operator
        }
        
        # Initialize environment state
        self.reset()
    
    def reset(self):
        """Reset environment to initial state"""
        self.current_state = np.random.normal(0, 1, self.state_size)
        self.attack_intensity = np.random.uniform(0.1, 0.9)
        self.defense_effectiveness = 0.5
        self.episode_step = 0
        return self.current_state
    
    def step(self, action):
        """Execute action and return next state, reward, done"""
        self.episode_step += 1
        
        # Calculate reward based on action effectiveness
        reward = self._calculate_reward(action)
        
        # Update environment state
        self._update_state(action)
        
        # Check if episode is done
        done = (self.episode_step >= self.max_episode_steps or 
                self.attack_intensity < 0.1 or 
                self.defense_effectiveness > 0.9)
        
        return self.current_state, reward, done
    
    def _calculate_reward(self, action):
        """Calculate reward based on action and current state"""
        base_reward = 0
        
        # Reward for reducing attack intensity
        if action == 1:  # rate_limit
            if self.attack_type in ['dos', 'port_scan']:
                base_reward += 10 * self.attack_intensity
            else:
                base_reward += 2
        
        elif action == 2:  # block_ip
            if self.attack_type in ['dos', 'malware']:
                base_reward += 15 * self.attack_intensity
            else:
                base_reward += 5
        
        elif action == 3:  # quarantine
            if self.attack_type in ['malware']:
                base_reward += 20 * self.attack_intensity
            else:
                base_reward += 3
        
        elif action == 4:  # escalate
            if self.attack_intensity > 0.7:
                base_reward += 8
            else:
                base_reward -= 5  # Penalty for unnecessary escalation
        
        elif action == 0:  # monitor
            if self.attack_intensity < 0.3:
                base_reward += 2  # Good to monitor low-intensity attacks
            else:
                base_reward -= 3  # Should take action on high-intensity attacks
        
        # Penalty for prolonged attacks
        time_penalty = -0.1 * self.episode_step
        
        # Bonus for maintaining system health
        health_bonus = 5 * self.defense_effectiveness
        
        return base_reward + time_penalty + health_bonus
    
    def _update_state(self, action):
        """Update environment state based on action"""
        # Simulate attack intensity changes
        if action in [1, 2, 3]:  # Active defense actions
            self.attack_intensity *= np.random.uniform(0.7, 0.9)
            self.defense_effectiveness = min(1.0, self.defense_effectiveness + 0.1)
        elif action == 0:  # Monitor only
            self.attack_intensity *= np.random.uniform(0.95, 1.05)
        
        # Add noise to state
        noise = np.random.normal(0, 0.1, self.state_size)
        self.current_state = np.clip(self.current_state + noise, -3, 3)
        
        # Update state with attack and defense metrics
        self.current_state[0] = self.attack_intensity
        self.current_state[1] = self.defense_effectiveness
        self.current_state[2] = self.episode_step / self.max_episode_steps


class DQNAgent:
    """Deep Q-Network agent for cybersecurity defense"""
    
    def __init__(self, state_size, action_size, learning_rate=0.001):
        self.state_size = state_size
        self.action_size = action_size
        self.memory = deque(maxlen=10000)
        self.epsilon = 1.0  # Exploration rate
        self.epsilon_min = 0.01
        self.epsilon_decay = 0.995
        self.learning_rate = learning_rate
        self.batch_size = 32
        self.target_update_freq = 100
        self.train_step = 0
        
        # Build neural networks
        self.q_network = self._build_model()
        self.target_network = self._build_model()
        self.update_target_network()
    
    def _build_model(self):
        """Build Deep Q-Network"""
        model = keras.Sequential([
            keras.layers.Dense(128, activation='relu', input_shape=(self.state_size,)),
            keras.layers.Dropout(0.2),
            keras.layers.Dense(64, activation='relu'),
            keras.layers.Dropout(0.2),
            keras.layers.Dense(32, activation='relu'),
            keras.layers.Dense(self.action_size, activation='linear')
        ])
        
        model.compile(
            optimizer=keras.optimizers.Adam(learning_rate=self.learning_rate),
            loss='mse'
        )
        return model
    
    def remember(self, state, action, reward, next_state, done):
        """Store experience in replay memory"""
        self.memory.append((state, action, reward, next_state, done))
    
    def act(self, state, training=True):
        """Choose action using epsilon-greedy policy"""
        if training and np.random.random() <= self.epsilon:
            return random.randrange(self.action_size)
        
        q_values = self.q_network.predict(state.reshape(1, -1), verbose=0)
        return np.argmax(q_values[0])
    
    def replay(self):
        """Train the model on a batch of experiences"""
        if len(self.memory) < self.batch_size:
            return
        
        batch = random.sample(self.memory, self.batch_size)
        states = np.array([e[0] for e in batch])
        actions = np.array([e[1] for e in batch])
        rewards = np.array([e[2] for e in batch])
        next_states = np.array([e[3] for e in batch])
        dones = np.array([e[4] for e in batch])
        
        # Current Q values
        current_q_values = self.q_network.predict(states, verbose=0)
        
        # Next Q values from target network
        next_q_values = self.target_network.predict(next_states, verbose=0)
        
        # Update Q values
        for i in range(self.batch_size):
            if dones[i]:
                current_q_values[i][actions[i]] = rewards[i]
            else:
                current_q_values[i][actions[i]] = rewards[i] + 0.95 * np.max(next_q_values[i])
        
        # Train the model
        self.q_network.fit(states, current_q_values, epochs=1, verbose=0)
        
        # Update exploration rate
        if self.epsilon > self.epsilon_min:
            self.epsilon *= self.epsilon_decay
        
        # Update target network periodically
        self.train_step += 1
        if self.train_step % self.target_update_freq == 0:
            self.update_target_network()
    
    def update_target_network(self):
        """Copy weights from main network to target network"""
        self.target_network.set_weights(self.q_network.get_weights())
    
    def save(self, filepath):
        """Save the trained model"""
        self.q_network.save(f"{filepath}_q_network.h5")
        
        # Save agent parameters
        params = {
            'epsilon': self.epsilon,
            'train_step': self.train_step,
            'state_size': self.state_size,
            'action_size': self.action_size
        }
        with open(f"{filepath}_params.json", 'w') as f:
            json.dump(params, f)
    
    def load(self, filepath):
        """Load a trained model"""
        self.q_network = keras.models.load_model(f"{filepath}_q_network.h5")
        self.target_network = keras.models.load_model(f"{filepath}_q_network.h5")
        
        # Load agent parameters
        with open(f"{filepath}_params.json", 'r') as f:
            params = json.load(f)
            self.epsilon = params['epsilon']
            self.train_step = params['train_step']


class ReinforcementLearningTrainer:
    """Trainer for RL agents in cybersecurity scenarios"""
    
    def __init__(self):
        self.agents = {}
        self.environments = {}
        self.training_history = {}
    
    def create_agents(self, attack_types=['dos', 'port_scan', 'malware', 'phishing']):
        """Create RL agents for each attack type"""
        for attack_type in attack_types:
            env = CyberSecurityEnvironment(attack_type)
            agent = DQNAgent(env.state_size, env.action_size)
            
            self.environments[attack_type] = env
            self.agents[attack_type] = agent
            self.training_history[attack_type] = []
    
    def train_agent(self, attack_type, episodes=1000):
        """Train RL agent for specific attack type"""
        if attack_type not in self.agents:
            print(f"No agent found for {attack_type}")
            return
        
        env = self.environments[attack_type]
        agent = self.agents[attack_type]
        scores = []
        
        print(f"Training RL agent for {attack_type}...")
        
        for episode in range(episodes):
            state = env.reset()
            total_reward = 0
            
            while True:
                action = agent.act(state)
                next_state, reward, done = env.step(action)
                
                agent.remember(state, action, reward, next_state, done)
                state = next_state
                total_reward += reward
                
                if done:
                    break
            
            # Train the agent
            agent.replay()
            scores.append(total_reward)
            
            # Log progress
            if episode % 100 == 0:
                avg_score = np.mean(scores[-100:])
                print(f"Episode {episode}, Average Score: {avg_score:.2f}, Epsilon: {agent.epsilon:.3f}")
        
        self.training_history[attack_type] = scores
        print(f"Training completed for {attack_type}")
    
    def train_all_agents(self, episodes=1000):
        """Train all RL agents"""
        for attack_type in self.agents.keys():
            self.train_agent(attack_type, episodes)
    
    def get_optimal_action(self, attack_type, network_state):
        """Get optimal defense action for given network state"""
        if attack_type not in self.agents:
            return 0  # Default to monitoring
        
        agent = self.agents[attack_type]
        return agent.act(network_state, training=False)
    
    def save_agents(self, save_dir='models/rl_agents'):
        """Save all trained RL agents"""
        os.makedirs(save_dir, exist_ok=True)
        
        for attack_type, agent in self.agents.items():
            filepath = f"{save_dir}/{attack_type}_agent"
            agent.save(filepath)
        
        # Save training history
        with open(f"{save_dir}/training_history.json", 'w') as f:
            json.dump(self.training_history, f, indent=2)
        
        print(f"RL agents saved to {save_dir}/")
    
    def load_agents(self, save_dir='models/rl_agents'):
        """Load pre-trained RL agents"""
        for attack_type in ['dos', 'port_scan', 'malware', 'phishing']:
            filepath = f"{save_dir}/{attack_type}_agent"
            if os.path.exists(f"{filepath}_q_network.h5"):
                env = CyberSecurityEnvironment(attack_type)
                agent = DQNAgent(env.state_size, env.action_size)
                agent.load(filepath)
                
                self.environments[attack_type] = env
                self.agents[attack_type] = agent
        
        # Load training history
        history_file = f"{save_dir}/training_history.json"
        if os.path.exists(history_file):
            with open(history_file, 'r') as f:
                self.training_history = json.load(f)
        
        print("RL agents loaded successfully!")


class HybridCyberDefense:
    """Hybrid system combining supervised ML and RL for cybersecurity"""
    
    def __init__(self):
        self.ml_models = None  # Will be loaded from existing system
        self.rl_trainer = ReinforcementLearningTrainer()
        self.action_history = deque(maxlen=1000)
    
    def initialize(self, ml_models):
        """Initialize with existing ML models"""
        self.ml_models = ml_models
        self.rl_trainer.create_agents()
    
    def detect_and_respond(self, network_features, attack_type):
        """Detect attack using ML and determine response using RL"""
        # Step 1: Detect attack using supervised ML
        if self.ml_models and attack_type in self.ml_models.models:
            prediction, confidence = self.ml_models.predict_attack(
                network_features.reshape(1, -1), attack_type
            )
            
            if prediction[0] == 1 and confidence[0] > 0.7:  # High confidence attack detected
                # Step 2: Use RL to determine optimal response
                rl_state = self._prepare_rl_state(network_features, confidence[0])
                optimal_action = self.rl_trainer.get_optimal_action(attack_type, rl_state)
                
                # Log action for learning
                self.action_history.append({
                    'attack_type': attack_type,
                    'confidence': confidence[0],
                    'action': optimal_action,
                    'timestamp': np.datetime64('now')
                })
                
                return {
                    'attack_detected': True,
                    'attack_type': attack_type,
                    'confidence': confidence[0],
                    'recommended_action': self.rl_trainer.environments[attack_type].actions[optimal_action],
                    'action_code': optimal_action
                }
        
        return {
            'attack_detected': False,
            'recommended_action': 'monitor',
            'action_code': 0
        }
    
    def _prepare_rl_state(self, network_features, confidence):
        """Prepare state vector for RL agent"""
        # Combine network features with detection confidence
        rl_state = np.zeros(20)  # Match environment state size
        
        # Use first 17 features from network data
        feature_count = min(17, len(network_features))
        rl_state[:feature_count] = network_features[:feature_count]
        
        # Add detection confidence and current time features
        rl_state[17] = confidence
        rl_state[18] = np.sin(2 * np.pi * (np.datetime64('now').astype(int) % 86400) / 86400)  # Time of day
        rl_state[19] = len(self.action_history) / 1000  # Recent activity level
        
        return rl_state
