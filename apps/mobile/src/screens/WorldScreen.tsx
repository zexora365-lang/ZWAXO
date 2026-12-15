
import {
  ScrollView,
  StyleSheet,
  Text,
  View,
} from 'react-native';

import { AnimatedGlassSurface } from '../components/glass';
import ScreenContainer from './ScreenContainer';
import ScreenHeader from '../components/ScreenHeader';
import { darkTheme, spacing } from '../design-system';

const features = [
  {
    title: 'About me',
    description: 'Tell your story and introduce yourself.',
    symbol: '◎',
  },
  {
    title: 'My creations',
    description: 'Showcase your ideas, projects and work.',
    symbol: '✦',
  },
  {
    title: 'My skills',
    description: 'Highlight what you know and what you do.',
    symbol: '◇',
  },
  {
    title: 'My opportunities',
    description: 'Show what you are building and looking for.',
    symbol: '↗',
  },
];

export default function WorldScreen() {
  return (
    <ScreenContainer>
      <ScrollView
        showsVerticalScrollIndicator={false}
        contentContainerStyle={styles.content}
      >
        <ScreenHeader
          title="My World"
          subtitle="Your identity. Your possibilities."
        />

        <AnimatedGlassSurface theme={darkTheme} style={styles.hero}>
          <View style={styles.avatar}>
            <Text style={styles.avatarLetter}>Z</Text>
          </View>

          <Text style={styles.name}>Your World</Text>
          <Text style={styles.handle}>@yourworld</Text>

          <Text style={styles.introduction}>
            This is your space to express who you are, share what you
            create and show the world where you want to go.
          </Text>

          <View style={styles.stats}>
            <Stat value="—" label="Connections" />
            <Stat value="—" label="Creations" />
            <Stat value="—" label="Followers" />
          </View>
        </AnimatedGlassSurface>

        <Text style={styles.sectionTitle}>Build your World</Text>

        <View style={styles.featureList}>
          {features.map((feature) => (
            <AnimatedGlassSurface
              key={feature.title}
              theme={darkTheme}
              style={styles.feature}
            >
              <View style={styles.featureIcon}>
                <Text style={styles.symbol}>{feature.symbol}</Text>
              </View>

              <View style={styles.featureText}>
                <Text style={styles.featureTitle}>
                  {feature.title}
                </Text>
                <Text style={styles.featureDescription}>
                  {feature.description}
                </Text>
              </View>
            </AnimatedGlassSurface>
          ))}
        </View>

        <Text style={styles.notice}>
          This is a sample Personal World. Profile editing and
          persistence will be connected to the backend later.
        </Text>
      </ScrollView>
    </ScreenContainer>
  );
}

function Stat({
  value,
  label,
}: {
  value: string;
  label: string;
}) {
  return (
    <View style={styles.stat}>
      <Text style={styles.statValue}>{value}</Text>
      <Text style={styles.statLabel}>{label}</Text>
    </View>
  );
}

const styles = StyleSheet.create({
  content: {
    padding: spacing.base,
    paddingTop: 16,
    paddingBottom: 36,
  },
  hero: {
    alignItems: 'center',
    padding: 22,
    marginTop: 20,
  },
  avatar: {
    width: 82,
    height: 82,
    borderRadius: 29,
    backgroundColor: 'rgba(169,149,255,0.22)',
    borderWidth: 1,
    borderColor: 'rgba(169,149,255,0.45)',
    alignItems: 'center',
    justifyContent: 'center',
  },
  avatarLetter: {
    color: '#D1C6FF',
    fontSize: 36,
    fontWeight: '900',
  },
  name: {
    color: '#F7F8FF',
    fontSize: 23,
    fontWeight: '800',
    marginTop: 15,
  },
  handle: {
    color: '#A995FF',
    fontSize: 12,
    marginTop: 5,
  },
  introduction: {
    color: '#A6ADC7',
    fontSize: 13,
    lineHeight: 21,
    textAlign: 'center',
    marginTop: 15,
  },
  stats: {
    width: '100%',
    flexDirection: 'row',
    justifyContent: 'space-around',
    borderTopWidth: 1,
    borderTopColor: 'rgba(255,255,255,0.12)',
    marginTop: 22,
    paddingTop: 18,
  },
  stat: {
    alignItems: 'center',
    gap: 5,
  },
  statValue: {
    color: '#F7F8FF',
    fontSize: 19,
    fontWeight: '800',
  },
  statLabel: {
    color: '#929AB8',
    fontSize: 10,
  },
  sectionTitle: {
    color: '#F7F8FF',
    fontSize: 20,
    fontWeight: '800',
    marginTop: 30,
    marginBottom: 15,
  },
  featureList: {
    gap: 12,
  },
  feature: {
    minHeight: 78,
    padding: 14,
    flexDirection: 'row',
    alignItems: 'center',
    gap: 13,
  },
  featureIcon: {
    width: 42,
    height: 42,
    borderRadius: 14,
    backgroundColor: 'rgba(169,149,255,0.16)',
    alignItems: 'center',
    justifyContent: 'center',
  },
  symbol: {
    color: '#C8BBFF',
    fontSize: 21,
  },
  featureText: {
    flex: 1,
    gap: 5,
  },
  featureTitle: {
    color: '#F7F8FF',
    fontSize: 14,
    fontWeight: '700',
  },
  featureDescription: {
    color: '#929AB8',
    fontSize: 11,
    lineHeight: 16,
  },
  notice: {
    color: '#747D9C',
    fontSize: 11,
    lineHeight: 18,
    marginTop: 22,
  },
});
