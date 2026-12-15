
import {
  ScrollView,
  StyleSheet,
  Text,
  View,
} from 'react-native';

import {
  AnimatedGlassSurface,
  AuroraGlow,
} from '../components/glass';

import ScreenContainer from './ScreenContainer';
import ScreenHeader from '../components/ScreenHeader';

import { darkTheme, spacing } from '../design-system';

export default function HomeScreen() {
  const theme = darkTheme;

  return (
    <ScreenContainer>
      <AuroraGlow
        color="#8065FF"
        size={240}
        opacity={0.12}
        style={{ top: 100, right: -150 }}
      />

      <ScrollView
        showsVerticalScrollIndicator={false}
        contentContainerStyle={styles.content}
      >
        <ScreenHeader
          title="ZWAXO"
          subtitle="Your world. Your next possibility."
        />

        <View style={styles.welcome}>
          <Text style={styles.eyebrow}>YOUR WORLD STARTS HERE</Text>

          <Text style={styles.headline}>
            Discover more.{'\n'}
            Become more.
          </Text>

          <Text style={styles.description}>
            Connect with people, explore ideas, create meaningful things
            and discover new possibilities.
          </Text>
        </View>

        <AnimatedGlassSurface theme={theme} style={styles.worldCard}>
          <Text style={styles.cardEyebrow}>YOUR PERSONAL WORLD</Text>

          <Text style={styles.cardTitle}>A space that is yours.</Text>

          <Text style={styles.cardDescription}>
            Express who you are, showcase what you do and share where
            you want to go.
          </Text>

          <View style={styles.cardAction}>
            <Text style={styles.actionText}>Explore your World  →</Text>
          </View>
        </AnimatedGlassSurface>

        <Text style={styles.sectionTitle}>Explore possibilities</Text>

        <View style={styles.discoveryGrid}>
          <DiscoveryCard
            title="Inspire"
            description="Ideas worth discovering"
            symbol="✦"
          />

          <DiscoveryCard
            title="Connect"
            description="People and communities"
            symbol="◎"
          />

          <DiscoveryCard
            title="Create"
            description="Bring ideas to life"
            symbol="+"
          />

          <DiscoveryCard
            title="Learn"
            description="Grow your knowledge"
            symbol="◇"
          />

          <DiscoveryCard
            title="Earn"
            description="Discover opportunities"
            symbol="↗"
          />

          <DiscoveryCard
            title="Explore"
            description="Find your next possibility"
            symbol="⌕"
          />
        </View>

        <View style={styles.footer}>
          <Text style={styles.footerText}>
            A World Beyond Social Media.
          </Text>
        </View>
      </ScrollView>
    </ScreenContainer>
  );
}

function DiscoveryCard({
  title,
  description,
  symbol,
}: {
  title: string;
  description: string;
  symbol: string;
}) {
  return (
    <AnimatedGlassSurface
      theme={darkTheme}
      style={styles.discoveryCard}
    >
      <View style={styles.symbolContainer}>
        <Text style={styles.symbol}>{symbol}</Text>
      </View>

      <Text style={styles.discoveryTitle}>{title}</Text>

      <Text style={styles.discoveryDescription}>
        {description}
      </Text>
    </AnimatedGlassSurface>
  );
}

const styles = StyleSheet.create({
  content: {
    paddingHorizontal: spacing.base,
    paddingTop: 16,
    paddingBottom: 32,
  },
  welcome: {
    marginTop: 28,
    marginBottom: 28,
  },
  eyebrow: {
    color: '#A995FF',
    fontSize: 10,
    fontWeight: '700',
    letterSpacing: 2,
    marginBottom: 12,
  },
  headline: {
    color: '#F7F8FF',
    fontSize: 36,
    lineHeight: 43,
    fontWeight: '800',
    letterSpacing: -1.3,
  },
  description: {
    color: '#A6ADC7',
    fontSize: 14,
    lineHeight: 23,
    marginTop: 14,
    maxWidth: 330,
  },
  worldCard: {
    padding: 20,
    marginBottom: 32,
  },
  cardEyebrow: {
    color: '#49C9F3',
    fontSize: 10,
    fontWeight: '700',
    letterSpacing: 1.5,
  },
  cardTitle: {
    color: '#F7F8FF',
    fontSize: 22,
    fontWeight: '700',
    marginTop: 14,
  },
  cardDescription: {
    color: '#A6ADC7',
    fontSize: 13,
    lineHeight: 21,
    marginTop: 8,
  },
  cardAction: {
    alignSelf: 'flex-start',
    marginTop: 20,
    paddingVertical: 10,
    paddingHorizontal: 14,
    borderRadius: 20,
    backgroundColor: 'rgba(169,149,255,0.16)',
  },
  actionText: {
    color: '#C8BBFF',
    fontSize: 12,
    fontWeight: '700',
  },
  sectionTitle: {
    color: '#F7F8FF',
    fontSize: 20,
    fontWeight: '700',
    marginBottom: 16,
  },
  discoveryGrid: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    gap: 12,
  },
  discoveryCard: {
    width: '48%',
    minHeight: 135,
    padding: 14,
  },
  symbolContainer: {
    width: 34,
    height: 34,
    borderRadius: 12,
    backgroundColor: 'rgba(169,149,255,0.16)',
    alignItems: 'center',
    justifyContent: 'center',
    marginBottom: 12,
  },
  symbol: {
    color: '#C8BBFF',
    fontSize: 20,
    fontWeight: '700',
  },
  discoveryTitle: {
    color: '#F7F8FF',
    fontSize: 15,
    fontWeight: '700',
  },
  discoveryDescription: {
    color: '#929AB8',
    fontSize: 11,
    lineHeight: 16,
    marginTop: 5,
  },
  footer: {
    alignItems: 'center',
    marginTop: 32,
  },
  footerText: {
    color: '#747D9C',
    fontSize: 11,
    letterSpacing: 0.5,
  },
});
